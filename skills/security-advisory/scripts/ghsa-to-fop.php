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
 * Write the FriendsOfPHP/security-advisories entries of GitHub repository security advisories.
 *
 * Each advisory is read with `gh api`, or from a JSON file saved from that API,
 * and needs a CVE ID. Each Composer package of the advisory gets a
 * PACKAGE/CVE-YYYY-NNNNN.yaml file, with a branch per range of versions:
 *
 *  - Symfony components, like symfony/symfony itself, get one branch per major
 *    version before 5.0 and one branch per minor version from 5.0;
 *  - other packages, like twig/twig, symfony/ux-icons or symfony/mcp-bundle, get
 *    one branch per major version.
 *
 * A pre-release, like 1.0.0-BETA2, belongs to the branch of the version it
 * prepares, and is written in lowercase, as FriendsOfPHP expects it.
 *
 * The branch that contains a patched version gets the date of the tag of that
 * version, read from the repository of the advisory. It gets "~" while the tag
 * doesn't exist, so run the script again on the day of the release. Other
 * branches get "~", like in the existing entries.
 *
 * Usage:
 *   ghsa-to-fop.php GHSA-xxxx-xxxx-xxxx|advisory.json [...] [options]
 *
 *   --repo=OWNER/NAME   Repository of the advisories and of their tags (default: symfony/symfony)
 *   --output=DIR        Checkout of FriendsOfPHP/security-advisories (default: the current directory)
 */

// the first major version of the packages that are older than 2.0, when a range has no lower bound
const FIRST_MAJOR = ['twig/twig' => 1];

const PRE_RELEASES = ['alpha' => 1, 'beta' => 2, 'rc' => 3];

function fail(string $message): never
{
    fwrite(\STDERR, $message."\n");
    exit(1);
}

function run(string ...$command): ?string
{
    $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes) ?: fail(\sprintf('Cannot run "%s".', $command[0]));
    $output = stream_get_contents($pipes[1]);
    stream_get_contents($pipes[2]);

    return 0 === proc_close($process) ? $output : null;
}

/**
 * @return array{int, int, int, array} The major, minor and patch numbers, then the pre-release, like [2, 1, 'BETA1'], or [] for a stable version
 */
function parseVersion(string $version): array
{
    if (!preg_match('/^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-?((alpha|beta|rc)(\d*)))?$/i', trim($version), $m)) {
        fail(\sprintf('Cannot parse the version "%s".', $version));
    }
    // in Composer, <1.0.0 excludes 1.0.0-BETA1, so a stable version gets an empty list, which sorts before any pre-release
    $preRelease = isset($m[4]) ? [PRE_RELEASES[strtolower($m[5])], (int) $m[6], $m[4]] : [];

    return [(int) $m[1], (int) ($m[2] ?? 0), (int) ($m[3] ?? 0), $preRelease];
}

function formatVersion(array $version): string
{
    return implode('.', array_slice($version, 0, 3)).($version[3] ? '-'.strtolower($version[3][2]) : '');
}

/**
 * @return array{0: ?array, 1: array}
 */
function parseRange(string $range): array
{
    $low = $high = null;

    foreach (array_filter(array_map('trim', explode(',', $range))) as $constraint) {
        if (!preg_match('/^(>=|<)\s*(.+)$/', $constraint, $m)) {
            fail(\sprintf('Cannot convert the version range "%s": only ">=" and "<" are supported.', $range));
        }
        if ('>=' === $m[1]) {
            $low = parseVersion($m[2]);
        } else {
            $high = parseVersion($m[2]);
        }
    }

    return [$low, $high ?? fail(\sprintf('The version range "%s" has no upper bound.', $range))];
}

function lastMinor(int $major): int
{
    // Symfony 2 went up to 2.8, the next majors stop at x.4
    return 2 === $major ? 8 : 4;
}

function tagDate(string $repo, array $version): string
{
    static $dates = [];
    $tag = 'v'.implode('.', array_slice($version, 0, 3)).($version[3] ? '-'.$version[3][2] : '');

    if (!isset($dates[$repo][$tag])) {
        $ref = json_decode(run('gh', 'api', "repos/$repo/git/ref/tags/$tag") ?? 'null', true);
        $date = match ($ref['object']['type'] ?? null) {
            'tag' => json_decode(run('gh', 'api', "repos/$repo/git/tags/{$ref['object']['sha']}") ?? 'null', true)['tagger']['date'] ?? null,
            'commit' => json_decode(run('gh', 'api', "repos/$repo/git/commits/{$ref['object']['sha']}") ?? 'null', true)['committer']['date'] ?? null,
            default => null,
        };
        $dates[$repo][$tag] = null === $date ? '~' : (new DateTimeImmutable($date))->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s');
    }

    return $dates[$repo][$tag];
}

/**
 * @return list<array{0: string, 1: array, 2: array, 3: bool}> The name, the range and whether the branch is the patched one
 */
function branches(string $package, ?array $low, array $high, bool $perMinor): array
{
    // without a lower bound, a range that ends before 2.0 starts at 0.0.0, like for symfony/mcp-bundle
    $start = $low ?? [FIRST_MAJOR[$package] ?? ($high[0] < 2 ? 0 : 2), 0, 0, []];
    $branches = [];

    for ($major = $start[0]; $major <= $high[0]; ++$major) {
        if (!$perMinor || $major < 5) {
            $bounds = [[$major.'.x', [$major, 0, 0, []], [$major + 1, 0, 0, []]]];
        } else {
            $bounds = [];
            for ($minor = 0; $minor <= lastMinor($major); ++$minor) {
                $next = $minor < lastMinor($major) ? [$major, $minor + 1, 0, []] : [$major + 1, 0, 0, []];
                $bounds[] = ["$major.$minor.x", [$major, $minor, 0, []], $next];
            }
        }

        foreach ($bounds as [$name, $from, $to]) {
            if ($to <= $start || $from >= $high) {
                continue;
            }
            $upper = min($high, $to);
            $branches[] = [$name, max($start, $from), $upper, $upper === $high];
        }
    }

    return $branches;
}

$options = $arguments = [];
foreach (array_slice($argv, 1) as $arg) {
    if (!preg_match('/^--([a-z-]+)(?:=(.*))?$/', $arg, $m)) {
        $arguments[] = $arg;
    } elseif (!\in_array($m[1], ['repo', 'output'], true)) {
        fail(\sprintf('Unknown option "--%s".', $m[1]));
    } else {
        $options[$m[1]] = $m[2] ?? true;
    }
}
$arguments ?: fail('Usage: ghsa-to-fop.php GHSA-xxxx-xxxx-xxxx|advisory.json [...] [options], see the header of this file.');
$repo = $options['repo'] ?? 'symfony/symfony';
$output = rtrim($options['output'] ?? getcwd(), '/');
is_dir($output) ?: fail(\sprintf('The output directory "%s" does not exist.', $output));

foreach ($arguments as $source) {
    $json = is_file($source) ? file_get_contents($source) : (run('gh', 'api', "repos/$repo/security-advisories/$source") ?? fail(\sprintf('Cannot read %s from %s.', $source, $repo)));
    $advisory = json_decode($json, true, 512, \JSON_THROW_ON_ERROR);
    $cveId = $advisory['cve_id'] ?? fail(\sprintf('%s has no CVE ID.', $advisory['ghsa_id']));

    $ranges = [];
    foreach ($advisory['vulnerabilities'] as $vulnerability) {
        if ('composer' !== $vulnerability['package']['ecosystem']) {
            fwrite(\STDERR, \sprintf("Skipping %s, an %s package.\n", $vulnerability['package']['name'], $vulnerability['package']['ecosystem']));
            continue;
        }
        $ranges[$vulnerability['package']['name']][] = parseRange($vulnerability['vulnerable_version_range']);
    }

    foreach ($ranges as $package => $packageRanges) {
        $perMinor = 'symfony/symfony' === $repo;
        usort($packageRanges, static fn ($a, $b) => $a[1] <=> $b[1]);

        $lines = [
            'title:     "'.addcslashes($cveId.': '.$advisory['summary'], '"\\').'"',
            'link:      https://symfony.com/'.strtolower($cveId),
            'cve:       '.$cveId,
            'ghsa:      '.$advisory['ghsa_id'],
            'branches:',
        ];
        foreach ($packageRanges as [$low, $high]) {
            foreach (branches($package, $low, $high, $perMinor) as [$name, $from, $to, $isPatched]) {
                $lines[] = "    $name:";
                $lines[] = '        time:     '.($isPatched ? tagDate($repo, $to) : '~');
                $lines[] = \sprintf("        versions: ['>=%s', '<%s']", formatVersion($from), formatVersion($to));
            }
        }
        $lines[] = 'reference: composer://'.$package;

        $file = "$output/$package/$cveId.yaml";
        is_dir(dirname($file)) || mkdir(dirname($file), 0777, true);
        file_put_contents($file, implode("\n", $lines)."\n");
        echo "$package/$cveId.yaml\n";
    }
}
