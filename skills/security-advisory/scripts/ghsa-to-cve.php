#!/usr/bin/env php
<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

/*
 * Build a CVE Record (CVE JSON 5.1.1) from a GitHub repository security advisory.
 *
 * The advisory is read with `gh api`, or from a JSON file saved from that API.
 * Its summary, description, packages and version ranges, CWEs, CVSS vectors,
 * credits and commit links are mapped to the record, with a link to the
 * https://symfony.com/cve-YYYY-NNNNN page of the advisory. An overlay file can
 * add or replace any field, for example tags, extra references or credits for
 * people who have no GitHub account. The script warns when the Credits section
 * of the advisory thanks someone that the record doesn't credit. The record is
 * then validated against the CVE JSON schema with opis/json-schema, which
 * Composer installs on first use in the cache directory.
 *
 * Usage:
 *   ghsa-to-cve.php GHSA-xxxx-xxxx-xxxx|advisory.json [options]
 *
 *   --repo=OWNER/NAME   Repository of the advisory (default: symfony/symfony)
 *   --cve=CVE-YYYY-N    CVE ID, when the advisory doesn't have one yet
 *   --org-id=UUID       CNA organization ID (default: $CVE_ORG_ID, or the ID of the Symfony CNA)
 *   --short-name=NAME   CNA short name (default: $CVE_SHORT_NAME, or "Symfony")
 *   --overlay=FILE      JSON merged into the record: {"cveMetadata": {...}, "cna": {...}}
 *                       Objects are merged recursively, lists are replaced, null removes a key
 *   --cna-only          Output only the CNA container, as `cve publish` expects it
 *   --output=FILE       Write the JSON to FILE instead of stdout
 *   --schema=FILE       Bundled CVE JSON schema (default: downloaded and cached)
 *   --no-validate       Skip the schema validation
 */

const SCHEMA_URL = 'https://raw.githubusercontent.com/CVEProject/cve-schema/v5.1.1/schema/docs/CVE_Record_Format_bundled.json';

// the registries of the package ecosystems, for the collectionURL of the affected products
const REGISTRIES = ['composer' => 'https://packagist.org', 'npm' => 'https://www.npmjs.com'];

const CREDIT_TYPES = [
    'analyst' => 'analyst',
    'finder' => 'finder',
    'reporter' => 'reporter',
    'coordinator' => 'coordinator',
    'remediation_developer' => 'remediation developer',
    'remediation_reviewer' => 'remediation reviewer',
    'remediation_verifier' => 'remediation verifier',
    'tool' => 'tool',
    'sponsor' => 'sponsor',
    'other' => 'other',
];

function fail(string $message): never
{
    fwrite(\STDERR, $message."\n");
    exit(1);
}

function run(string ...$command): string
{
    $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes) ?: fail(\sprintf('Cannot run "%s".', $command[0]));
    $output = stream_get_contents($pipes[1]);
    $error = stream_get_contents($pipes[2]);

    if (0 !== proc_close($process)) {
        fail(\sprintf('"%s" failed: %s', implode(' ', $command), trim($error ?: $output)));
    }

    return $output;
}

function merge(array $base, array $overlay): array
{
    foreach ($overlay as $key => $value) {
        if (null === $value) {
            unset($base[$key]);
        } elseif (\is_array($value) && !array_is_list($value) && isset($base[$key]) && \is_array($base[$key]) && !array_is_list($base[$key])) {
            $base[$key] = merge($base[$key], $value);
        } else {
            $base[$key] = $value;
        }
    }

    return $base;
}

function sections(string $markdown): array
{
    $sections = [];
    $name = 'description';

    foreach (preg_split('/\R/u', $markdown) as $line) {
        if (preg_match('/^#{1,3}\s+(.+?)\s*$/', $line, $m)) {
            $name = strtolower($m[1]);
            continue;
        }
        $sections[$name][] = $line;
    }

    return array_map(static fn ($lines) => trim(implode("\n", $lines)), $sections);
}

function toPlainText(string $markdown): string
{
    $text = preg_replace('/^```[^\n]*\n(.*?)^```\s*$/ms', '$1', $markdown);
    $text = preg_replace('/!?\[([^\]]*)\]\([^)]*\)/', '$1', $text);
    $text = preg_replace('/(\*\*|__)(.+?)\1/', '$2', $text);
    $text = preg_replace('/`([^`\n]+)`/', '$1', $text);
    $text = preg_replace('/^\s*[*-]\s+/m', '- ', $text);

    return trim(preg_replace("/\n{3,}/", "\n\n", $text));
}

/**
 * Returns the names that a Credits section thanks, as in "We would like to thank A for
 * reporting the issue, B and C for reporting it independently, and D for providing the fix."
 */
function thankedNames(string $markdown): array
{
    if (!preg_match('/\bthanks?(?: to)? (.+)$/is', preg_replace('/\s+/', ' ', toPlainText($markdown)), $m)) {
        return [];
    }

    // each " for " ends a list of names, and what follows it starts with a role
    $parts = explode(' for ', $m[1]);
    array_pop($parts);

    $names = [];
    foreach ($parts as $i => $part) {
        if ($i) {
            // the names come after the first comma, or after the last "and" when there is no comma
            $part = false !== ($p = strpos($part, ', ')) ? substr($part, $p + 2) : (false !== ($p = strrpos($part, ' and ')) ? substr($part, $p + 5) : '');
        }
        foreach (preg_split('/, (?:and )?| and /', preg_replace('/^and /', '', $part)) as $name) {
            if ('' !== $name = trim($name)) {
                $names[] = $name;
            }
        }
    }

    return $names;
}

function normalizeName(string $name): string
{
    // affiliations like "Jane Doe (ACME)" may be written in one place and not in the other
    return mb_strtolower(trim(preg_replace('/\s*\([^)]*\)$/', '', $name)));
}

function normalizeVersion(string $version, bool $isComposer): string
{
    $version = ltrim(trim($version), 'vV');

    if ($isComposer && preg_match('/^\d+(\.\d+)?$/', $version)) {
        $version .= str_repeat('.0', 2 - substr_count($version, '.'));
    }

    return $version;
}

function versionRange(string $range, bool $isComposer): array
{
    $entry = ['version' => '0', 'status' => 'affected'];
    $exact = null;

    foreach (array_filter(array_map('trim', explode(',', $range))) as $constraint) {
        if (!preg_match('/^(>=|<=|>|<|=)?\s*(.+)$/', $constraint, $m)) {
            fail(\sprintf('Cannot parse the version range "%s".', $range));
        }
        $version = normalizeVersion($m[2], $isComposer);

        match ($m[1]) {
            '>=' => $entry['version'] = $version,
            '<' => $entry['lessThan'] = $version,
            '<=' => $entry['lessThanOrEqual'] = $version,
            '', '=' => $exact = $version,
            default => fail(\sprintf('The version range "%s" has an exclusive lower bound, which CVE records cannot express: use an overlay.', $range)),
        };
    }

    if (null !== $exact) {
        return ['version' => $exact, 'status' => 'affected'];
    }

    if (!isset($entry['lessThan']) && !isset($entry['lessThanOrEqual'])) {
        // "*" stands for an arbitrarily large version in the CVE Record format
        $entry['lessThan'] = '*';
    }

    // "custom" would be valid, but it prevents tools from computing the status of a version
    return $entry + ['versionType' => 'semver'];
}

function severity(float $score): string
{
    return match (true) {
        $score >= 9.0 => 'CRITICAL',
        $score >= 7.0 => 'HIGH',
        $score >= 4.0 => 'MEDIUM',
        $score > 0.0 => 'LOW',
        default => 'NONE',
    };
}

function validate(array $record, string $schemaFile, string $cacheDir): array
{
    if (!is_file($cacheDir.'/vendor/autoload.php')) {
        run('composer', 'require', '--quiet', '--no-interaction', '--working-dir='.$cacheDir, 'opis/json-schema:^2.4');
    }
    require_once $cacheDir.'/vendor/autoload.php';

    $schema = json_decode(file_get_contents($schemaFile), false, 512, \JSON_THROW_ON_ERROR);
    $validator = new Opis\JsonSchema\Validator();
    $validator->setMaxErrors(50);
    $validator->resolver()->registerRaw($schema, $schema->{'$id'});
    // Only the "Published" branch of the schema applies, the errors of the "Rejected" one would be noise
    $result = $validator->validate(json_decode(json_encode($record)), $schema->{'$id'}.'#/oneOf/0');

    if ($result->isValid()) {
        return [];
    }

    $errors = [];
    foreach ((new Opis\JsonSchema\Errors\ErrorFormatter())->format($result->error(), true) as $path => $messages) {
        foreach ($messages as $message) {
            $errors[] = $path.': '.$message;
        }
    }

    return $errors;
}

$options = $arguments = [];
foreach (array_slice($argv, 1) as $arg) {
    if (!preg_match('/^--([a-z-]+)(?:=(.*))?$/', $arg, $m)) {
        $arguments[] = $arg;
    } elseif (!\in_array($m[1], ['repo', 'cve', 'org-id', 'short-name', 'overlay', 'cna-only', 'output', 'schema', 'no-validate'], true)) {
        fail(\sprintf('Unknown option "--%s".', $m[1]));
    } else {
        $options[$m[1]] = $m[2] ?? true;
    }
}
$source = $arguments[0] ?? fail('Usage: ghsa-to-cve.php GHSA-xxxx-xxxx-xxxx|advisory.json [options], see the header of this file.');
$repo = $options['repo'] ?? 'symfony/symfony';

$advisory = json_decode(is_file($source) ? file_get_contents($source) : run('gh', 'api', "repos/$repo/security-advisories/$source"), true, 512, \JSON_THROW_ON_ERROR);
$cveId = $options['cve'] ?? $advisory['cve_id'] ?? fail(\sprintf('%s has no CVE ID: pass --cve.', $advisory['ghsa_id']));
$orgId = $options['org-id'] ?? getenv('CVE_ORG_ID') ?: 'b5aa5c7f-767d-4597-9c64-3ac08b8711c6';
$shortName = $options['short-name'] ?? getenv('CVE_SHORT_NAME') ?: 'Symfony';
$repoUrl = 'https://github.com/'.$repo;

$sections = sections($advisory['description'] ?? '');
$resolution = preg_replace('/^The patch(es)? for this issue (is|are) available.*$/mi', '', $sections['resolution'] ?? '');
// Credits stay out of the description, as required by the CNA rules
$markdown = trim(($sections['description'] ?? '')."\n\n".trim($resolution));

$products = [];
foreach ($advisory['vulnerabilities'] ?? [] as $vulnerability) {
    $package = $vulnerability['package'];
    $isComposer = 'composer' === $package['ecosystem'];
    $key = $package['ecosystem'].':'.$package['name'];

    if (!isset($products[$key])) {
        if (isset(REGISTRIES[$package['ecosystem']])) {
            $products[$key] = [
                'vendor' => ucfirst(ltrim(strtok($package['name'], '/'), '@')),
                'product' => $package['name'],
                'collectionURL' => REGISTRIES[$package['ecosystem']],
                'packageName' => $package['name'],
                'repo' => $repoUrl,
            ];
        } else {
            [$vendor, $product] = str_contains($package['name'], '/') ? explode('/', $package['name'], 2) : [$package['name'], $package['name']];
            $products[$key] = ['vendor' => $vendor, 'product' => $product];
        }
        $products[$key] += ['defaultStatus' => 'unaffected', 'versions' => []];
    }

    if ($vulnerability['vulnerable_version_range'] ?? null) {
        $products[$key]['versions'][] = versionRange($vulnerability['vulnerable_version_range'], $isComposer);
    }
}

$problemTypes = [];
foreach ($advisory['cwes'] ?? [] as $cwe) {
    $problemTypes[] = ['descriptions' => [[
        'lang' => 'en',
        'cweId' => $cwe['cwe_id'],
        'description' => $cwe['cwe_id'].' '.$cwe['name'],
        'type' => 'CWE',
    ]]];
}

$metrics = [];
foreach (['cvss_v4' => 'cvssV4_0', 'cvss_v3' => 'cvssV3_1'] as $field => $format) {
    $cvss = $advisory['cvss_severities'][$field] ?? null;

    if (!($cvss['vector_string'] ?? null)) {
        continue;
    }
    if ('cvssV3_1' === $format && str_starts_with($cvss['vector_string'], 'CVSS:3.0/')) {
        $format = 'cvssV3_0';
    }
    $metrics[] = [
        'format' => 'CVSS',
        'scenarios' => [['lang' => 'en', 'value' => 'GENERAL']],
        $format => [
            'version' => 'cvssV4_0' === $format ? '4.0' : substr($format, 5, 1).'.'.substr($format, 7, 1),
            'vectorString' => $cvss['vector_string'],
            'baseScore' => (float) $cvss['score'],
            'baseSeverity' => severity((float) $cvss['score']),
        ],
    ];
}
if (!$metrics && ($advisory['severity'] ?? null)) {
    $metrics[] = ['other' => ['type' => 'Textual description of severity', 'content' => ['text' => $advisory['severity']]]];
}

$references = [
    ['url' => 'https://symfony.com/'.strtolower($cveId), 'name' => $cveId, 'tags' => ['vendor-advisory']],
    ['url' => $advisory['html_url'], 'name' => $advisory['ghsa_id'], 'tags' => ['vendor-advisory']],
];
preg_match_all('{https://github\.com/[\w.-]+/[\w.-]+/commit/[0-9a-f]{7,40}}', $advisory['description'] ?? '', $commits);
foreach (array_unique($commits[0]) as $url) {
    $references[] = ['url' => $url, 'tags' => ['patch']];
}

$credits = [];
foreach ($advisory['credits_detailed'] ?? [] as $credit) {
    $login = $credit['user']['login'];
    $name = trim(run('gh', 'api', "users/$login", '--jq', '.name // ""')) ?: $login;
    $credits[] = ['lang' => 'en', 'value' => $name, 'type' => CREDIT_TYPES[$credit['type']] ?? 'other'];
}

$cna = array_filter([
    'providerMetadata' => ['orgId' => $orgId, 'shortName' => $shortName],
    'title' => $advisory['summary'],
    'datePublic' => $advisory['published_at'] ?? null,
    'descriptions' => [[
        'lang' => 'en',
        'value' => toPlainText($markdown),
        'supportingMedia' => [['type' => 'text/markdown', 'base64' => false, 'value' => $markdown]],
    ]],
    'affected' => array_values($products),
    'problemTypes' => $problemTypes,
    'metrics' => $metrics,
    'references' => $references,
    'credits' => $credits,
    'source' => ['advisory' => $advisory['ghsa_id'], 'discovery' => 'UNKNOWN'],
    'x_generator' => ['engine' => 'symfony/ghsa-to-cve'],
]);

$record = [
    'dataType' => 'CVE_RECORD',
    'dataVersion' => '5.1.1',
    'cveMetadata' => array_filter([
        'cveId' => $cveId,
        'assignerOrgId' => $orgId,
        'assignerShortName' => $shortName,
        'state' => 'PUBLISHED',
        'datePublished' => $advisory['published_at'] ?? null,
    ]),
    'containers' => ['cna' => $cna],
];

if (isset($options['overlay'])) {
    $overlay = json_decode(file_get_contents($options['overlay']), true, 512, \JSON_THROW_ON_ERROR);
    $record['cveMetadata'] = merge($record['cveMetadata'], $overlay['cveMetadata'] ?? []);
    $record['containers']['cna'] = merge($record['containers']['cna'], $overlay['cna'] ?? []);
}

$credited = array_map(normalizeName(...), array_column($record['containers']['cna']['credits'] ?? [], 'value'));
// a link to a credited GitHub account is credited, even when the name of the profile is spelled another way
$logins = array_map('strtolower', array_column(array_column($advisory['credits_detailed'] ?? [], 'user'), 'login'));
array_push($credited, ...$logins);
preg_match_all('{\[([^\]]+)\]\(https://github\.com/([\w-]+)/?\)}', $sections['credits'] ?? '', $links, \PREG_SET_ORDER);
foreach ($links as [, $name, $login]) {
    if (\in_array(strtolower($login), $logins, true)) {
        $credited[] = normalizeName($name);
    }
}
foreach (thankedNames($sections['credits'] ?? '') as $name) {
    if (!\in_array(normalizeName($name), $credited, true)) {
        fwrite(\STDERR, \sprintf("Warning: the Credits section of %s thanks \"%s\", but the record doesn't credit them: add them with an overlay.\n", $advisory['ghsa_id'], $name));
    }
}

if (!isset($options['no-validate'])) {
    $cacheDir = (getenv('XDG_CACHE_HOME') ?: getenv('HOME').'/.cache').'/symfony-cve';
    @mkdir($cacheDir, 0o777, true);
    $schema = $options['schema'] ?? $cacheDir.'/CVE_Record_Format_bundled-5.1.1.json';

    if (!is_file($schema)) {
        file_put_contents($schema, file_get_contents(SCHEMA_URL) ?: fail('Cannot download '.SCHEMA_URL));
    }

    if ($errors = validate($record, $schema, $cacheDir)) {
        fail(\sprintf("The record of %s is not valid:\n- %s", $cveId, implode("\n- ", $errors)));
    }
}

$json = json_encode(isset($options['cna-only']) ? $record['containers']['cna'] : $record, \JSON_PRETTY_PRINT | \JSON_UNESCAPED_SLASHES | \JSON_UNESCAPED_UNICODE | \JSON_THROW_ON_ERROR)."\n";

if (isset($options['output'])) {
    file_put_contents($options['output'], $json);
} else {
    echo $json;
}
