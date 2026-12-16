# Integrations / Entegrasyonlar

The PHP scanner can be used by **other repositories** without installing the web panel.
It does not require an API key, database or external analysis service. Use only on
source/directory trees you have permission to inspect.

## GitHub Actions

[Install from GitHub Marketplace](https://github.com/marketplace/actions/ceviroyun-php-security-scanner).

Add a workflow to your own PHP repository. Replace `REVIEWED_COMMIT_SHA` with
a reviewed full commit SHA from the scanner repository.

```yaml
name: PHP security triage
on: [push, pull_request]
permissions:
  contents: read
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: shivammathur/setup-php@v2
        with:
          php-version: '8.3'
          coverage: none
      - uses: ceviroyun-hue/Ceviroyun@REVIEWED_COMMIT_SHA
        with:
          path: .
          fail-on: high
```

For production, pin **all** Actions to reviewed full commit SHAs. This composite
action uses PHP and Bash already present on a Linux runner. It rejects a
scan directory outside the checkout, and does not install dependencies or execute
the scanned application's code. Do not use a privileged `pull_request_target`
workflow to scan untrusted pull requests. Avoid passing secrets to scan jobs.

The public log contains counts only, not paths or source text. Defaults:
5,000 files, 2 MiB per file and 60 seconds; vendor, node_modules, .git and
symlinks are skipped. This is an indicator scan, not a comprehensive audit.
A completed traversal may still have skipped files.
`fail-on: none` reports only, `high` fails on high findings, and `medium`
fails on high or medium findings. Incomplete or capped scans fail regardless.
Always independently review indicators and false positives.

## Composer — install from Packagist

The beta is listed on [Packagist](https://packagist.org/packages/ceviroyun-hue/php-security-scanner). In a **trusted** PHP project, install the development dependency:

```sh
composer require --dev "ceviroyun-hue/php-security-scanner:1.4.0-beta.2"
php vendor/bin/pss-scan . --fail-on=high
```

Review the beta release source and lock the resolved commit; pin a reviewed
full commit SHA for GitHub Actions. This is an integration preview, not a
production security audit. Use Composer only for trusted
projects, and disable unnecessary plugins and scripts. The scanner itself has
no Composer runtime dependency.

For a local download, run `php bin/pss-scan /path/to/project`. Append
`--json` to get paths, rule IDs and line numbers without source snippets.
Keep JSON reports private. Exit codes: 0 = threshold not reached, 1 = finding
threshold reached, 2 = invalid options, scan failure or incomplete result.

## Other security projects

Combine independent signals from [PHPStan](https://github.com/phpstan/phpstan)
or [Psalm](https://github.com/vimeo/psalm) for deeper static analysis;
[OSV](https://github.com/google/osv.dev) and
[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
for the optional built-in advisory checks. These are complementary tools
and upstream resources, **not** partnerships, endorsements or bundled code.
No PHPStan/Psalm installation is required or performed by this scanner.
Consider [YARA](https://github.com/VirusTotal/yara) separately for maintained
file-signature rules; this scanner does not bundle or execute YARA rules.

## Türkçe

Başka PHP projesinin `.github/workflows/` dizinine yukarıdaki GitHub Actions
örneğini ekleyebilir, tarayıcı deposundaki incelediğiniz commit kimliğini
`REVIEWED_COMMIT_SHA` yerine yazabilirsiniz. Tarama kaynak dosyalarını
çalıştırmaz, değiştirmez ve ağ üzerinden göndermez. Log yalnızca özet sayıları
içerir; dosya yolları JSON seçeneğinde bulunur, özel tutulmalıdır.

Composer kullanan projeler için yukarıdaki Packagist kurulum komutları
kullanılabilir. cPanel paneli için Composer
zorunlu değildir. Çıkış kodları: 0 eşik aşılmadı; 1 bulgu eşiği karşılandı;
2 geçersiz kullanım, hata veya kısmi/sınırlandırılmış tarama. Atlanan
dosyalar olabileceğinden temiz bir sonuç güvenlik garantisi değildir.

[Community beta testing / Gönüllü beta testleri](https://github.com/ceviroyun-hue/Ceviroyun/issues/3): share reproducible results from authorized test projects, not private files or credentials. Independent adoption has not yet been verified.

## Combined analysis in a trusted development checkout

Install compatible versions for your PHP environment:

```sh
composer require --dev phpstan/phpstan vimeo/psalm
php vendor/bin/pss-scan . --fail-on=high
php vendor/bin/phpstan analyse src --level=5
php vendor/bin/psalm --init
php vendor/bin/psalm
composer audit
```

Adjust `src` to your source directory and review generated Psalm configuration. Run checks independently in CI. Third-party analyzers and Composer can execute project/plugin code; never use them on a suspected compromised production checkout. This example is not yet end-to-end verified. No new runtime dependency is introduced.

Türkçe: Bu araçları yalnızca güvenilir geliştirme ortamında çalıştırın. Her kontrolü ayrı CI adımında çalıştırın. cPanel kurulumu değişmez.
