<?php
declare(strict_types=1);
namespace SecuLens;
use PhpParser\Node;
use PhpParser\NodeFinder;

/**
 * Intraprocedural taint tracking: user input assigned to local variables is followed,
 * in source order, to dangerous calls within the same function (or the file's top level).
 * Nested functions, closures and arrow functions are separate scopes. There is no
 * interprocedural or type-based resolution.
 */
final class Dataflow
{
    public const SUMMARIES = [
        'CODE' => 'Untrusted input reaches dynamic code execution',
        'COMMAND' => 'Untrusted input reaches command execution',
        'SQL' => 'Untrusted input reaches a query string',
        'HTML' => 'Untrusted input reaches HTML output',
        'PATH' => 'Untrusted input reaches a file path',
        'DESERIALIZATION' => 'Untrusted input reaches deserialization',
    ];
    public const RECOMMENDATION = 'Validate, escape or parameterize the input before this call, or confirm the value cannot be controlled by a user.';
    private const SUPERGLOBALS = ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES'];
    private const SANITIZERS = ['intval','floatval','boolval','escapeshellarg','escapeshellcmd','htmlspecialchars','htmlentities','strip_tags','basename','urlencode','rawurlencode','filter_var'];
    private const SANITIZING_METHODS = ['quote', 'real_escape_string'];
    private const COMMANDS = ['exec','system','shell_exec','passthru','popen','proc_open','pcntl_exec'];
    private const FILES = ['file_get_contents','fopen','readfile','file','unlink','file_put_contents','opendir','scandir'];
    private const SQL_FUNCTIONS = ['mysqli_query','mysqli_multi_query','pg_query'];
    private const SQL_METHODS = ['query', 'exec', 'prepare'];
    private const INCLUDES = [Node\Expr\Include_::TYPE_INCLUDE => 'include', Node\Expr\Include_::TYPE_INCLUDE_ONCE => 'include_once', Node\Expr\Include_::TYPE_REQUIRE => 'require', Node\Expr\Include_::TYPE_REQUIRE_ONCE => 'require_once'];

    /** @var list<array<string,mixed>> */
    private array $findings = [];
    /** @var array<string,array{0:string,1:int}> */
    private array $tainted = [];

    private function __construct(private readonly string $file) {}

    /** @param Node[] $nodes */
    public static function findings(array $nodes, string $file): array
    {
        $flow = new self($file);
        $flow->scan($nodes);
        foreach ((new NodeFinder())->findInstanceOf($nodes, Node\FunctionLike::class) as $function) {
            $flow->scan($function->getStmts() ?? []);
        }
        return $flow->findings;
    }

    /** @param Node[] $nodes */
    private function scan(array $nodes): void
    {
        $this->tainted = [];
        foreach ($nodes as $node) { $this->walk($node); }
    }

    /** Builtin function name, or null for a namespaced user function or dynamic call. */
    private static function functionName(Node $n): ?string
    {
        if (!$n instanceof Node\Expr\FuncCall || !$n->name instanceof Node\Name) { return null; }
        $name = strtolower($n->name->toString());
        return $n->name->isUnqualified() || ($n->name instanceof Node\Name\FullyQualified && !str_contains($name, '\\')) ? $name : null;
    }

    /** @return Node\Expr[] */
    private static function args(Node\Expr\CallLike $call): array
    {
        return $call->isFirstClassCallable() ? [] : array_map(static fn(Node\Arg $a): Node\Expr => $a->value, $call->getArgs());
    }

    private static function sourceLabel(Node $n): ?string
    {
        if ($n instanceof Node\Expr\Variable && is_string($n->name) && in_array($n->name, self::SUPERGLOBALS, true)) { return '$'.$n->name; }
        if (self::functionName($n) === 'file_get_contents') {
            $args = self::args($n);
            if (isset($args[0]) && $args[0] instanceof Node\Scalar\String_ && strtolower($args[0]->value) === 'php://input') { return 'php://input'; }
        }
        return null;
    }

    private static function sanitizes(Node $n): bool
    {
        if ($n instanceof Node\Expr\Cast\Int_ || $n instanceof Node\Expr\Cast\Double || $n instanceof Node\Expr\Cast\Bool_) { return true; }
        if (in_array(self::functionName($n), self::SANITIZERS, true)) { return true; }
        return ($n instanceof Node\Expr\MethodCall || $n instanceof Node\Expr\StaticCall) && $n->name instanceof Node\Identifier && in_array(strtolower($n->name->toString()), self::SANITIZING_METHODS, true);
    }

    /** @return array{0:string,1:string,2:Node[]}|null kind, label, checked expressions */
    private static function sink(Node $n): ?array
    {
        if ($n instanceof Node\Expr\Eval_) { return ['CODE', 'eval', [$n->expr]]; }
        if ($n instanceof Node\Expr\Include_) { return ['CODE', self::INCLUDES[$n->type] ?? 'include', [$n->expr]]; }
        if ($n instanceof Node\Expr\ShellExec) { return ['COMMAND', 'backticks', $n->parts]; }
        if ($n instanceof Node\Stmt\Echo_) { return ['HTML', 'echo', $n->exprs]; }
        if ($n instanceof Node\Expr\Print_) { return ['HTML', 'print', [$n->expr]]; }
        $name = self::functionName($n);
        if ($name !== null) {
            $args = self::args($n);
            if (in_array($name, self::COMMANDS, true)) { return ['COMMAND', $name, $args]; }
            if (in_array($name, self::SQL_FUNCTIONS, true)) { return ['SQL', $name, $args]; }
            if ($name === 'unserialize') { return ['DESERIALIZATION', $name, array_slice($args, 0, 1)]; }
            if (in_array($name, self::FILES, true)) { return ['PATH', $name, array_slice($args, 0, 1)]; }
            return null;
        }
        if (($n instanceof Node\Expr\MethodCall || $n instanceof Node\Expr\StaticCall) && $n->name instanceof Node\Identifier) {
            $method = $n->name->toString();
            if (!in_array(strtolower($method), self::SQL_METHODS, true)) { return null; }
            if ($n instanceof Node\Expr\MethodCall) {
                $label = ($n->var instanceof Node\Expr\Variable && is_string($n->var->name) ? '$'.$n->var->name : '').'->'.$method;
            } else {
                $label = ($n->class instanceof Node\Name ? $n->class->getAttribute('originalName', $n->class)->toString() : '').'::'.$method;
            }
            return ['SQL', $label, array_slice(self::args($n), 0, 1)];
        }
        return null;
    }

    /** @return Node[] direct child nodes in source order */
    private static function children(Node $n): array
    {
        $children = [];
        foreach ($n->getSubNodeNames() as $name) {
            $value = $n->$name;
            if ($value instanceof Node) { $children[] = $value; }
            elseif (is_array($value)) { foreach ($value as $item) { if ($item instanceof Node) { $children[] = $item; } } }
        }
        return $children;
    }

    /** @return array{0:string,1:int}|null source label and line */
    private function taint(Node $expr): ?array
    {
        $best = null; $bestPos = PHP_INT_MAX;
        $visit = function (Node $n) use (&$visit, &$best, &$bestPos): void {
            if ($n instanceof Node\FunctionLike || self::sanitizes($n)) { return; }
            $label = self::sourceLabel($n);
            if ($label !== null || ($n instanceof Node\Expr\Variable && is_string($n->name) && isset($this->tainted[$n->name]))) {
                $origin = $label !== null ? [$label, $n->getStartLine()] : $this->tainted[$n->name];
                if ($n->getStartFilePos() < $bestPos) { $best = $origin; $bestPos = $n->getStartFilePos(); }
                return;
            }
            foreach (self::children($n) as $child) { $visit($child); }
        };
        $visit($expr);
        return $best;
    }

    /** @param array{0:string,1:int}|null $origin */
    private function bind(?Node $target, ?array $origin): void
    {
        if ($target instanceof Node\Expr\Variable && is_string($target->name)) {
            if ($origin !== null) { $this->tainted[$target->name] = $origin; } else { unset($this->tainted[$target->name]); }
        } elseif ($target instanceof Node\Expr\List_ || $target instanceof Node\Expr\Array_) {
            foreach ($target->items as $item) { if ($item !== null) { $this->bind($item->value, $origin); } }
        }
    }

    private function walk(Node $n): void
    {
        if ($n instanceof Node\FunctionLike) { return; }
        $sink = self::sink($n);
        if ($sink !== null) {
            [$kind, $label, $checked] = $sink;
            foreach ($checked as $expr) {
                $origin = $this->taint($expr);
                if ($origin === null) { continue; }
                $line = $n->getStartLine();
                $this->findings[] = ['category'=>'security','ruleId'=>"PHP-TAINT-$kind",'subject'=>$this->file,'status'=>'review','summary'=>self::SUMMARIES[$kind],'evidence'=>"source {$origin[0]} (line {$origin[1]}) -> sink $label (line $line)",'recommendation'=>self::RECOMMENDATION,'file'=>$this->file,'line'=>$line];
                break;
            }
        }
        if ($n instanceof Node\Stmt\Foreach_) {
            $origin = $this->taint($n->expr);
            $this->bind($n->valueVar, $origin);
            $this->bind($n->keyVar, $origin);
        }
        foreach (self::children($n) as $child) { $this->walk($child); }
        if ($n instanceof Node\Expr\Assign || $n instanceof Node\Expr\AssignRef) {
            $this->bind($n->var, $this->taint($n->expr));
        } elseif ($n instanceof Node\Expr\AssignOp) {
            $origin = $this->taint($n->expr);
            if ($origin !== null) { $this->bind($n->var, $origin); }
        }
    }
}
