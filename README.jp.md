# SecuLens for PHP

[English](README.md) | [日本語](README.jp.md)

SPDX・CycloneDX（JSON形式）のSBOMから、顧客への報告やチーム内レビューに使える日本語または英語のWordレポートを作成する、SecuLensの独立したPHP実装です。依存関係をOSVの脆弱性情報と照合し、SPDXライセンスポリシーの確認、PHPのAST解析を行い、判定根拠を含む結果をJSONでも出力します。Python、Node.js、Trivyの実行環境は不要です。

[![サンプルSBOMから生成した日本語Wordレポートの1ページ目](https://raw.githubusercontent.com/masahiroid/seculens/main/samples/preview-ja.png)](https://github.com/masahiroid/seculens/blob/main/samples/report-ja.docx)

**インストール前に確認できるサンプル：** 入力SBOMはこのリポジトリの[`examples/cyclonedx.json`](https://github.com/masahiroid/seculens-php/blob/main/examples/cyclonedx.json)です。同じSBOMとnpm版同梱の合成脆弱性データから、架空の顧客名でnpm版が生成した[Wordレポート](https://github.com/masahiroid/seculens/blob/main/samples/report-ja.docx)と[JSON](https://github.com/masahiroid/seculens/blob/main/samples/report-ja.json)を確認できます。このリポジトリの`examples/database.json`は別の合成レコードのため、これを使うと検出結果が異なります。

詳しい使い方：[Zennの実演記事](https://zenn.dev/masahiroid/articles/seculens-evidence-and-rescan)・[TIPの製品ページ](https://tip.co.jp/seculens/)・[npm版](https://github.com/masahiroid/seculens/blob/main/README.jp.md)。エディター上でSBOMを確認するなら[SBOM Vulnerability Scanner](https://marketplace.visualstudio.com/items?itemName=masahirocom.sbom-vulnerability-scanner)、CIや定期実行でレポートを作るならSecuLensが向いています。

脆弱性の一致は指定データベースに基づく根拠、ASTの検出は確認候補です。完全なSAST、悪用可能性、法的な適合性の確定は行いません。

## インストール

PHP 8.2以降、Composer 2、PHP拡張`curl`・`dom`・`mbstring`・`xml`・`zip`が必要です。依存ライブラリが必要とする拡張もComposerが確認します。

[Packagist](https://packagist.org/packages/masahiroid/seculens)からプロジェクトに導入します。

```sh
composer require --dev masahiroid/seculens
vendor/bin/seculens --help
```

CLI名は`seculens`、Composerのパッケージ名は必須のベンダー名を含む`masahiroid/seculens`です。同梱のサンプルSBOMから日本語Wordレポートを作成するには、次のコマンドを実行します（説明用の合成データベースを使うため、ネットワークには接続しません）。

```sh
vendor/bin/seculens scan vendor/masahiroid/seculens/examples/cyclonedx.json \
  --db vendor/masahiroid/seculens/examples/database.json \
  --policy vendor/masahiroid/seculens/examples/policy.json \
  --customer "Sample Customer Inc." --target "Demo Storefront" \
  --lang ja --report-style customer --output reports/sample
```

`reports/sample/report.docx`と`reports/sample/report.json`が作成されます。自分のSBOMを検査するときは`--db …`の代わりに`--fetch-osv`を指定します。この場合はネットワーク接続が必要で、パッケージ名とエコシステムを`api.osv.dev`へ送信します。

ソースから使う場合は、リポジトリをクローンするか、[GitHub Releases](https://github.com/masahiroid/seculens-php/releases)のソースアーカイブを展開して（依存ライブラリは同梱していません）、次を実行します。

```sh
git clone https://github.com/masahiroid/seculens-php.git
cd seculens-php
composer install --no-dev
php bin/seculens
```

ソースから使う場合は、このREADMEの`seculens`を`php bin/seculens`に読み替えてください。

## 対話ウィザード

インストールしたCLIは引数なしの`seculens`、ソースからは`php bin/seculens`で起動します。既定は英語です。言語選択で`ja`を入力すると日本語になります。日本語で直接開始する場合：

```sh
php bin/seculens wizard --lang ja
```

既存SBOMの検査またはSBOM生成を選びます。検査ではSBOM、ローカルDBまたはOSV取得、任意のライセンスポリシーとPHPソース、顧客名・対象名・作成者、レポート形式、出力先、検出時の終了方針を設定します。ウィザードでは顧客提出用レポートが既定です。最後に設定を確認し、開始を明示的に選択してください。

入力終了（EOF）や開始確認の拒否では検査・生成を開始しません。`pcntl`対応環境ではCtrl+Cで終了コード130になります。相対パスは現在の作業フォルダーを基準に指定してください。

## 既存SBOMの検査

保存済みOSVデータベースでオフライン検査：

```sh
php bin/seculens scan bom.json --db database.json --policy policy.json \
  --source ./src --customer "顧客企業" --target "顧客Webサービス" \
  --issuer "評価チーム" --lang ja --report-style customer --output reports/customer
```

リポジトリの実演用サンプル：

```sh
php bin/seculens scan examples/cyclonedx.json --db examples/database.json \
  --policy examples/policy.json --source examples --lang ja \
  --report-style customer --output reports/demo
```

**同梱の脆弱性情報は架空の実演データです。本番の脆弱性DBではありません。** 出力は`report.docx`、`report.json`、元の`sbom.json`、`database.json`です。SBOMとDBのテキストをSHA-256ハッシュで特定できます。同じスナップショットで照合結果を再現できますが、生成日時とDOCXのメタデータは異なる場合があります。

OSVから候補を取得する場合は明示的に指定します。

```sh
php bin/seculens scan bom.json --fetch-osv --output reports/live
```

`--fetch-osv`ではパッケージ名とエコシステムを`api.osv.dev`へ送信し、照合はローカルで行います。ソースコード、バージョン、SBOM全体は送信しません。ウィザードには実行前に送信内容を表示します。通信失敗や不正な応答では検査を停止します。`--db`による検査はネットワーク接続を使いません。`--db`と`--fetch-osv`はどちらか一方を指定してください。

## ロックファイル整合性とクールオフ

検査のたびに、`--source`のディレクトリ（指定がなければSBOMと同じディレクトリ）にある`package-lock.json`と`composer.lock`を読み込み、次を報告します。

- `SC-INSECURE-REGISTRY-URL`: `http://`で取得・ダウンロードされるパッケージ。
- `SC-INTEGRITY-MISMATCH`: `package-lock.json`の`integrity`値が、同じ名前・バージョン・アルゴリズムのSBOMハッシュのどれとも一致しない。SBOMの16進ハッシュは、npmと同じbase64に変換して比較します。

ロックファイルがない、または読み込めない場合は対象外です。このチェックはネットワークを使いません。

```sh
php bin/seculens scan sbom.json --db database.json --cool-off 7 --output reports
```

`--cool-off 日数`（1〜3650）を指定すると、公開から指定日数未満のnpm・PyPI・Packagistのリリースを`SC-PACKAGE-AGE-UNVERIFIED`として報告します。パッケージ名とバージョンを`registry.npmjs.org`、`pypi.org`、`repo.packagist.org`に送信します。公開日を取得できなかったリリースは指摘になりませんが、その場合はレポートの制約事項（Word報告書を含む）に、一部のコンポーネントでクールオフ期間を確認できなかった旨を記載します。MCPの`seculens_scan`ツールでも`lockfileDir`と`coolOffDays`として指定でき、結果にはレポートの`limitations`が含まれます。

## SBOMの生成

[Syft](https://github.com/anchore/syft)を別途導入して実行します。

```sh
php bin/seculens sbom ./project --format cyclonedx --output bom.cdx.json
php bin/seculens sbom ./project --format spdx --output bom.spdx.json
```

`--syft /path/to/syft`で実行ファイルを指定できます。引数を個別に渡してSyftを実行し、出力の対応項目を検証します。検査対象プロジェクトのインストールやコード実行は行いません。他のツールで生成したSBOMも直接読み込めます。SyftでComposerの依存関係を取得し、その脆弱性・ライセンス評価はSecuLens内のPHP実装で行います。

## 修正ガイダンス

使用したDBに修正版の記載がある場合、脆弱性の指摘に`remediation.upgradeTo`を付けます。これは、導入中のバージョンより新しい`fixed`のうち、統合したどのアドバイザリにも該当しない最小のバージョンです。推奨対応も「Upgrade to X or later, …」（Word日本語版では「X以降へ更新し…」）になります。根拠はDBスナップショットのみなので、更新後の動作を必ず検証してください。該当するバージョンがない指摘は従来の推奨対応のままです。

## レビュアーノート

`--notes`で指摘にレビュアーのコメントを付けます。

```json
{
  "schemaVersion": "1.0",
  "notes": [
    { "ruleId": "GHSA-xxxx-xxxx-xxxx", "subject": "pkg:npm/lodash@4.17.20", "author": "セキュリティチーム", "text": "3月のリリースで更新予定。" }
  ]
}
```

- `ruleId`は指摘のルールIDまたは関連IDに一致します。`subject`（任意）で対象を1つに限定できます。一致したノートはファイル順に指摘の`notes`（source、author、text）へ追加し、Word報告書では指摘の下に表示します。
- どの指摘にも一致しないノートは、確認用の`NOTE-UNMATCHED`を追加します。ノートはステータスや終了コードを変えず、SecuLensは内容を検証しません。
- `seculens validate notes.json --kind notes`で`schemas/notes-1.0.schema.json`に照らして検証できます。MCPの`seculens_scan`も同じ内容を`notes`として受け付けます。

## レポートテンプレート

テンプレートでWord報告書の文言と構成を再利用できます。

```json
{
  "schemaVersion": "1.0",
  "title": "四半期サプライヤーセキュリティ評価",
  "introduction": "本評価は12月1日に納品されたリリース候補を対象とします。",
  "closing": "ご質問は security@example.com までお寄せください。",
  "issuer": "Example Security",
  "style": "customer",
  "language": "ja",
  "includeComponents": false
}
```

```sh
seculens scan sbom.json --db osv.json --template template.json
```

- `schemaVersion`以外はすべて任意です。`title`は表題を置き換え、`introduction`は冒頭の要約の後、`closing`は報告書の末尾に入ります。`includeComponents: false`で構成部品の表を省略します。
- `style`、`language`、`issuer`は既定値です。コマンドラインの`--report-style`、`--lang`、`--issuer`が優先します。
- `seculens validate template.json --kind template`で`schemas/template-1.0.schema.json`に照らして検証できます。テンプレートはJSON報告書を変えません。

## 対応入力と照合範囲

- SPDX 2.2／2.3 JSONのパッケージ・依存関係情報。
- CycloneDX 1.4〜1.7 JSONのコンポーネント、入れ子のコンポーネント、依存関係情報。
- バージョンを含むPackage URL：`pkg:npm`・`pkg:pypi`・`pkg:composer`。
- npmのSemVer、PyPIのPEP 440とパッケージ名の正規化。
- Packagist：Composerの正規化に従います。先頭の`v`、1〜4桁の数値、ビルドメタデータの無視、安定度サフィックスの順序 dev < alpha（`a`）< beta（`b`）< RC < stable < patch（`pl`、`p`）。ブランチ指定（`dev-main`、`1.x-dev`）は未評価です。
- OSVの明示的な影響バージョン、`SEMVER`／`ECOSYSTEM`範囲、修正版・最終影響版・上限の境界、撤回済み情報、ページ分割。同じ脆弱性の別名はコンポーネントごとに統合します。

不正・未対応・不完全な範囲は未評価として記録します。GIT範囲のみの情報、他のエコシステム、SPDX 3、XMLは未対応です。入力検証はSecuLensが使う項目に限られ、規格全体への適合検証ではありません。DBの完全性や脆弱なコードへの到達可能性は確認できません。**「照合なし」は指定DBに一致がないという意味で、脆弱性がないことを保証しません。**

## ライセンスポリシー

```json
{
  "allow": ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC"],
  "deny": ["AGPL-3.0-only", "AGPL-3.0-or-later"]
}
```

SPDX式の`AND`・`OR`・括弧・`WITH`例外を解析します。`AND`は全分岐の許可、`OR`はいずれかの選択肢の許可が必要です。例外は式全体をポリシーへ登録してください。同一項目の許可・拒否が競合した場合は拒否を優先します。不明・独自・未記載のライセンスは要確認です。ポリシー未指定の場合も要確認とします。宣言の正確性、ソースのライセンス、配布義務、規制への適合は検証しません。

## 優先度付け

ポリシーファイルに任意の `context` を追加すると、環境に合わせて脆弱性を順位付けできます。指定しない場合、レポートに優先度は付きません。重大度とCVSSスコアは変わりません。

```json
{
  "allow": ["MIT"],
  "context": {
    "defaults": { "exposure": "internal", "justification": "社内ネットワークでのみ稼働" },
    "components": [
      { "name": "lodash", "ecosystem": "npm", "reachability": "not-reachable", "justification": "ビルドスクリプトでのみ使用" }
    ]
  }
}
```

基準は、CriticalがP1、HighとUnratedがP2、MediumがP3、LowとNoneがP4です。指定した要素ごとにP1〜P4の範囲で1段階動きます。NoneはP4のままです。

| 要素 | 上げる | 変えない | 下げる |
|---|---|---|---|
| `exposure` | `internet` | `internal` | `isolated` |
| `reachability` | `reachable` | `unknown` | `not-reachable` |
| `criticality` | `high` | `medium` | `low` |

パッケージ名（指定があれば`ecosystem`も）が一致し、その要素を指定している最初の`components`の項目が使われ、なければ`defaults`が使われます。どの項目にも`justification`が必須です。各指摘の`priority`には、使った要素、効果、出典、根拠を記録し、Wordレポートにも表示します。SecuLensは申告内容を検証しないため、優先度は悪用可能性を確定するものではありません。

## 適用除外（waiver）

適用除外は、承認済みの判断として指摘への対応を期限まで見送ることを記録します。`--waivers`でファイルを指定します。

```json
{
  "schemaVersion": "1.0",
  "waivers": [
    {
      "ruleId": "GHSA-xxxx-xxxx-xxxx",
      "subject": "pkg:npm/example@1.2.3",
      "justification": "該当関数は本番ビルドで使用していない",
      "approvedBy": "セキュリティチーム",
      "expires": "2027-03-31"
    }
  ]
}
```

```sh
seculens scan sbom.json --db osv.json --waivers waivers.json --fail-on-findings
```

- `ruleId`は指摘のルールIDまたは関連ID（エイリアス）のいずれかに一致します。`subject`（任意）は指摘の対象と完全一致が必要で、省略するとすべての対象に適用します。
- `justification`、`approvedBy`、`expires`（`YYYY-MM-DD`、当日を含む。レポート作成日（UTC）と比較）は必須です。未知のキーや不正な日付は終了コード2で拒否します。
- 適用除外した指摘は状態と根拠をそのまま残し、`waiver`（出典、理由、承認者、期限）を記録します。除外されるのは終了コードの判定のみで、Wordレポートでは指摘の下に表示します。
- 期限切れの適用除外は適用されず、確認用の`WAIVER-EXPIRED`を追加します。どの指摘にも一致しない場合は`WAIVER-UNMATCHED`を追加します。
- `seculens validate waivers.json --kind waivers`で`schemas/waivers-1.0.schema.json`に照らして検証できます。MCPの`seculens_scan`も同じ内容を`waivers`として受け付けます。

## ベースライン差分

2つの`report.json`（例: 前月のレポートと今回のレポート）を比較します。

```sh
seculens diff baseline/report.json reports/report.json -o diff.json --fail-on-new
```

- 指摘はカテゴリ、ルールID、対象、ファイルの組で対応付けます。行番号、概要、根拠の違いは無視します。同じ組が複数ある場合はレポート内の順に対応付けます。
- 各項目は`new`（新規）、`resolved`（解消）、`changed`（変更）、`unchanged`（変更なし）のいずれかです。`changes`には`status`、`severity`（レベル）、`priority`（レベル）、`waiver`のうち異なるものが入ります。
- 今回の指摘に適用除外がなく、ベースラインの適用除外が今回のレポート日付（UTC）でまだ有効な場合は、`carriedWaiver`として引き継ぎます。期限切れの適用除外は引き継がず、項目は`changed`になります。
- `-o`を省略すると差分JSONを標準出力に出します。`--fail-on-new`は、適用除外のない新規指摘に影響のある脆弱性、拒否ライセンス、セキュリティ候補があれば終了コード`1`を返します。不正なレポートは終了コード`2`です。
- 出力は`schemas/diff-1.1.schema.json`に従います（`seculens validate diff.json --kind diff`）。MCPの`seculens_diff`は`baselinePath`と`currentPath`を受け付けます。

## PHPのAST解析

`--source`で[nikic/PHP-Parser](https://github.com/nikic/PHP-Parser)を使い、`.php`ファイルをインポート・実行せずに解析します。

- `eval`、シェル実行関数、バッククォート。
- `unserialize`、非リテラルのinclude／requireパス、用途確認が必要な`md5`／`sha1`。
- `query`／`exec`メソッドへ渡す連結・補間された文字列。呼び出し先の型は解決しません。
- 循環的複雑度が10を超える関数、制御構造のネストが4を超える関数。論理演算、null合体、case、matchの分岐、三項演算も複雑度に加算します。入れ子の関数は個別に測定します。

データフロールール（`PHP-TAINT-*`）は、1つの関数内（またはファイルのトップレベル）でユーザー入力をソースの記述順に追跡します。ソースは`$_GET`、`$_POST`、`$_REQUEST`、`$_COOKIE`、`$_FILES`、`file_get_contents('php://input')`です。代入、`list()`／`[...]`への代入、`.=`などの複合代入、`foreach`の変数、文字列連結、変数展開、関数呼び出しを通じて汚染が伝わり、再代入、`(int)`／`(float)`／`(bool)`キャスト、`intval`、`floatval`、`boolval`、`escapeshellarg`、`escapeshellcmd`、`htmlspecialchars`、`htmlentities`、`strip_tags`、`basename`、`urlencode`、`rawurlencode`、`filter_var`、`quote`／`real_escape_string`メソッドを通すと解除されます。シンクは`eval`とinclude／require（`PHP-TAINT-CODE`）、シェル実行関数とバッククォート（`PHP-TAINT-COMMAND`）、`query`・`exec`・`prepare`呼び出しの第1引数と`mysqli_query`・`mysqli_multi_query`・`pg_query`（`PHP-TAINT-SQL`）、`echo`と`print`（`PHP-TAINT-HTML`）、`file_get_contents`・`fopen`・`readfile`・`unlink`などファイル関数の第1引数（`PHP-TAINT-PATH`）、`unserialize`（`PHP-TAINT-DESERIALIZATION`）です。根拠には`source $_GET (line 3) -> sink system (line 5)`のようにソースとシンクの行を記録します。引数はソースとして扱わず、クロージャーとアロー関数は別のスコープです。分岐は条件を考慮せず記述順に読みます。

関数のインポートは構文から識別します。名前空間のフォールバック、同名のローカル関数、変数による呼び出し、関数間のデータフロー、呼び出し先の型は完全には解決しません。未検出や手動確認が必要な候補があり得ます。セキュリティに関係しないハッシュ用途まで危険と断定しません。構文エラーや、明示的に指定したソースにPHPファイルがない場合は解析範囲の不足です。vendor、依存関係・ビルドフォルダー、シンボリックリンクはスキップします。

## 顧客提出用Wordレポート

`--report-style customer`で表紙、要約、重大度の色分け、番号付き指摘一覧・詳細、構成部品の評価表、根拠ハッシュ、ページ番号を含むWordレポートを生成します。直接実行では`standard`、ウィザードでは`customer`が既定です。

`--customer`・`--target`・`--issuer`は顧客名・対象名・作成者です。対象名は未指定時にSBOMのファイル名になります。既定の`--lang en`は英語、`--lang ja`は主要な見出し・要約・組み込みルールの概要と推奨対応を日本語にします。脆弱性情報の本文や技術的な根拠には元の言語が残ります。

Critical／Highは赤、Mediumは黄、Lowは青、Noneは緑、Unratedは灰色で、色とラベルを併記します。重大度は検証済みCVSS 3.0／3.1基本ベクトル、CVSS 4.0ベクトル、またはOSVのDBラベルに基づきます。該当する`affected.severity`は全体のベクトルより優先します。別名統合時には根拠を残し、対応する最も高い重大度を表示します。CVSS 2や不正ベクトルは保存しますが計算せず、他に根拠がなければUnratedです。本文、コード候補、ライセンスから重大度を推測しません。CVSS 0／Noneも脆弱性がないことの証明ではありません。

日本語DOCXにはNoto Sans JP（SIL OFL 1.1）を埋め込み、容量が約4 MB増えます。LibreOfficeの描画で体裁を確認していますが、閲覧環境によって最終的な改ページは変わる場合があります。元の重大度情報、フィールドパス、参照先はJSONスキーマ1.1に保存します。他言語版と形式を揃え、PHPの`sourceAnalysis`には発見・解析済みファイル数も記録します。

## スキーマ検証

```sh
seculens validate sbom.json                 # SPDX 2.2/2.3 または CycloneDX 1.4〜1.7 JSON
seculens validate report.json --kind report # SecuLens レポートスキーマ 1.1〜1.4
seculens validate waivers.json --kind waivers # SecuLens 適用除外ファイル 1.0
seculens validate diff.json --kind diff       # SecuLens レポート差分 1.0〜1.1
seculens validate notes.json --kind notes   # SecuLens レビュアーノート 1.0
seculens validate template.json --kind template # SecuLens レポートテンプレート 1.0
```

同梱の公式スキーマ（`schemas/`、出典・ハッシュ・ライセンスはそのREADME参照）でオフライン検証します。出力はJSON `{valid, schema, errors[]}` です。終了コード `0` は妥当、`2` は不正・未対応バージョン・入力エラーです。構造と書式の検証のみで、SBOMの網羅性や検出結果の正しさは保証しません。

## 終了コード

- `0`：解析範囲の不足なく検査完了。検出結果が残る場合があります。
- `1`：`--fail-on-findings`指定時に脆弱性、拒否ライセンス、セキュリティ確認候補を検出。
- `2`：入力不正、実行エラー、解析範囲の不足。指定時は検出による終了コード1が優先されます。
- 有効な適用除外がある指摘は、終了コード`1`・`2`の判定に含めません。
- `130`：`pcntl`対応環境でのCtrl+C中断。

## ライブラリAPI

```php
use SecuLens\Assessment;
use SecuLens\Database;
use SecuLens\Json;
use SecuLens\WordReport;

$records = Database::validate(Json::decode(file_get_contents('database.json')));
$report = Assessment::scan(file_get_contents('bom.json'), $records, [
    'customer' => '顧客企業',
    'target' => 'Webサービス',
    'policy' => ['allow' => ['MIT', 'Apache-2.0']],
]);
WordReport::write($report, 'report.docx', 'ja', 'customer', '評価チーム');
```

`SecuLens\Analysis::scan($source)`はPHP解析の`findings`・`metadata`を返します。`SecuLens\Runner::scan($options)`はCLIと同様の検査・出力をまとめて実行します。

## 開発

```sh
composer install
composer validate --strict
composer lint
composer test
composer audit
```

[設計](docs/architecture.md)・[セキュリティポリシー](SECURITY.md)も参照してください。コードはApache-2.0、同梱フォントはSIL OFL 1.1です。[NOTICE](NOTICE)に第三者の資産を記載しています。脆弱性情報には情報源のライセンスが適用されます。TrivyおよびSECULENSという名称の光学レンズ企業とは独立したプロジェクトです。
