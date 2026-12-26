---
name: security-advisory
description: >
  Take a Symfony vulnerability from its private issue to a published advisory
  and CVE Record. Covers counting the CVE IDs, drafting the GitHub security
  advisory, reserving the CVE ID as Symfony's CNA, and publishing the CVE Record
  with scripts/ghsa-to-cve.php. Use when a finding is triaged as a
  vulnerability. Also use it to count the CVEs of a report, draft an advisory,
  reserve or reject a CVE ID, or publish a CVE Record.
---

# Symfony Security Advisories and CVE Records

Symfony assigns CVE IDs as a CNA, under the CVE Program's CNA Operational
Rules. Our scope covers the projects hosted in the `symfony`, `symfony-cli`,
`symfony-tools`, `twigphp` and `symfonycorp` GitHub organizations. A project
hosted elsewhere is out of scope, even when members of the team maintain it,
like php-runtime. Rule numbers below refer to version 4.2.1 of these rules. The
`security-triage` skill decides first whether a finding is a vulnerability at
all; this skill takes over once it is one.

This is the one process for all these projects. When a project needs
something else, improve this skill instead of writing a skill of its own.

Each step keeps the process we already use, with a private issue and a
private fix PR. The draft advisory goes to the GitHub repository where the
affected package is developed, like symfony/symfony, symfony/ux or
twigphp/twig. The CNA part adds the counting of CVE IDs, their reservation,
and the CVE Record that we publish after the advisory.

Every advisory gets a post in the [Security Advisories](https://symfony.com/blog/category/security-advisories)
category of the Symfony blog, our distribution point (4.5.2.2). Whatever the
project, https://symfony.com/cve-YYYY-NNNNN leads to that post.

Lists below are examples drawn from past cases. They are starting points, not
limits. The commands write `<skill>` for the directory of this file.

## Get access to CVE Services

Reserving an ID and publishing a record need a personal account on CVE
Services. Ask an admin of our CNA to create yours. `cve org users` lists the
accounts and their roles.

```bash
cve user create -u you@example.com --name-first Jane --name-last Doe
```

The command prints the API key of the new account, once. The admin sends it
over a private channel, and can renew it with `cve user reset-key -u`. An
account can't be deleted, only disabled.

Install cvelib, for example with `pipx install cvelib`. Keep your credentials
in a file that only you can read, like `~/.config/cve-services/prod.env`:

```bash
CVE_USER=you@example.com
CVE_ORG=Symfony
CVE_API_KEY=...
CVE_ENVIRONMENT=prod
```

Load the file with `set -a; . ~/.config/cve-services/prod.env; set +a`. Then
check your access with `cve ping`, `cve org` and `cve quota`. Never commit an
API key, and never paste one in an issue or in a prompt.

The test instance of CVE Services has its own accounts, API keys and
organization ID. Keep them in a second file, with `CVE_ENVIRONMENT=test`, to
try a command there first. Anyone can read a test record at
https://cveawg-test.mitre.org/api/cve/CVE-YYYY-NNNNN.

Red Hat is our Root CNA. Write to rootcna-coordination@redhat.com for questions
about the program or about our account.

## 1. Count the CVE IDs

One CVE ID per Independently Fixable vulnerability (4.2.11), which means one
draft advisory per CVE ID, and one fix PR per advisory on each branch. For
example:

- two flaws fixed by the same commit get two IDs and two PRs when each could
  be fixed alone;
- a flaw that only matters through another one gets the same ID as that other
  one (4.1.10, 4.2.15). Two flaws that each have an impact alone get two IDs,
  even when an attack uses both;
- the same flaw in several packages that use the same vulnerable code gets one
  ID, which lists every affected package (4.2.13);
- when unsure whether two issues are independently fixable, assign one ID
  (4.2.12);
- the residue of an incomplete fix can get a new ID (4.2.8), like the
  "Incomplete Fix for CVE-..." advisories;
- a vulnerability in a dependency keeps the CVE ID of that dependency, and
  updating it in Symfony isn't a new vulnerability (4.1.11). If the dependency
  belongs to another CNA, it assigns first (4.2.16.6);
- a flaw in symfony.com or in a service that we host, like SymfonyInsight or
  SymfonyConnect, gets no ID, since our fix leaves nothing for others to
  update.

A vulnerability that also affects versions out of maintenance gets the same ID,
with those versions listed as affected (4.2.17.8). One that only affects such
versions gets the `unsupported-when-assigned` tag (4.2.17.1).

Ask the reporter whether they requested a CVE ID elsewhere, like from MITRE or
from a research CNA (4.2.16.8). If they did, agree on who assigns before
reserving one. Our acknowledgment asks this question and how the reporter
wants to be credited, so look for the answers in the issue first.

## 2. Draft the advisory

Each advisory gets its own fix PR, so that the merge commit of the fix can
mention the CVE ID.

Create the draft with `gh api -X POST repos/OWNER/REPO/security-advisories
--input draft.json`, using a published advisory of the same project as
template. Then add the teams with a PATCH of `collaborating_teams`, since the
POST rejects this field: `mergers` and `security` on symfony/symfony, `ux` on
symfony/ux, `ai` on symfony/ai. Read the current description from the API
before you change it, since someone else may have edited it. Write a draft as
if it were final, without notes like "to be confirmed".

To let someone outside the team read a fix, like a reporter, add them as
collaborator of the draft. Then create the temporary private fork of the
draft, and push the fix there:
`gh api -X POST repos/OWNER/REPO/security-advisories/GHSA-xxxx-xxxx-xxxx/forks`.
Never add them to a team, since the `security` team can read every report.

Each field of the draft becomes a field of the CVE Record, so fill them all:

- **Summary**: the title of the record.
- **Description**: `### Description`, `### Resolution` and `### Credits`
  sections. The first two become the description of the record. The Credits
  section stays out of it, since descriptions MUST NOT credit anyone (5.2.4).
  End the Resolution with the patch links, as in "The patches for this issue
  are available [here](https://github.com/OWNER/REPO/commit/...)". They
  become the patch references of the record. A commit of the fix PR keeps its
  hash when it's merged in the public repository, so you can write the link
  before the release.
- **Affected products**: one entry per affected package and maintained branch,
  with the vulnerable range and the patched version. A component of the
  symfony/symfony monorepo also needs entries for `symfony/symfony`, which
  contains it. Write ranges like `>=6.1, <6.4.39`. Give a precise lower bound
  only when a known version introduced the flaw. Otherwise use the major
  version, like `>=7, <7.4.13`, and no lower bound on the oldest branch. A
  branch that gets no more releases has no patched version of its own. The
  range of the next branch covers it, like `>=8, <8.1.7`.
- **CWE**: required (5.1.7). Prefer the most specific weakness, and add the
  impact class when it helps, like CWE-184 with CWE-918.
- **CVSS**: a 4.0 vector. An advisory has a single vector, and setting one
  with `cvss_vector_string` replaces the other version. Explain the value of
  each metric in the private issue, so that reviewers can check it. Compute
  the score before you propose a vector. In 4.0, `AT:P` lowers a score less
  than people expect.
- **Credits**: GitHub accounts with their role (finder, reporter, remediation
  developer...). Ask people how they want to be credited. Those without a
  GitHub account are credited with an overlay, see step 4. List each account
  once, since the API answers with an empty 500 error when a login appears
  twice.

## 3. Reserve the CVE ID

Reserve the ID with cvelib once the draft is complete, for the year of the
reservation or of the disclosure (4.2.19):

```bash
cve reserve                     # one ID; add a count for several
gh api -X PATCH repos/OWNER/REPO/security-advisories/GHSA-xxxx-xxxx-xxxx -f cve_id=CVE-YYYY-NNNNN
```

Never use the "Request CVE ID" button of GitHub: GitHub would assign its own
ID. An ID that ends up unused MUST be rejected (4.5.3.5), for example when two
reports turn out to be the same flaw:
`cve reject CVE-YYYY-NNNNN -j '{"rejectedReasons": [{"lang": "en", "value": "..."}]}'`.

Then the ID goes everywhere the vulnerability is tracked, for example:

- to the reporter (4.3.3);
- on the fix PRs, with the `Has CVE` label;
- at the start of the title of the blog post, followed by the summary of the
  advisory, so that https://symfony.com/cve-2026-12345 finds the post;
- in the entry for FriendsOfPHP/security-advisories, prepared in private until
  the release. The script below writes a `CVE-YYYY-NNNNN.yaml` file for each Composer package
  of the advisory, `symfony/symfony` included. Until the tags exist, the
  branches that get a fix have `time: ~`, so run the script again on the day
  of the release. Then run `php validator.php` in the checkout.

```bash
php <skill>/scripts/ghsa-to-fop.php GHSA-xxxx-xxxx-xxxx [...] --repo=OWNER/REPO --output=path/to/security-advisories
```

The blog post is written from the advisory too, with a script of the private
repository of the team. A member of the team checks the drafts. Then the posts
are published right after the advisories.

## 4. Publish the CVE Record

Publish the advisory and the blog post first, since the record MUST NOT be
the first public disclosure (5.3.1). Then publish the record within 24 hours,
and no later than 72 hours (4.5.1.3, 4.5.1.4):

```bash
php <skill>/scripts/ghsa-to-cve.php GHSA-xxxx-xxxx-xxxx --cna-only --output=cna.json
cve publish CVE-YYYY-NNNNN -f cna.json
cve show CVE-YYYY-NNNNN -c       # check the published record
```

The script uses the organization ID of our CNA. The test instance has another
one, so set `CVE_ORG_ID` there, to what `cve org --raw | jq -r .UUID` prints.

The script reads the advisory with `gh api`, from symfony/symfony unless
`--repo=OWNER/REPO` says otherwise. It maps the fields of the advisory to the
record, and adds a link to the https://symfony.com/cve-YYYY-NNNNN page. Then it
validates the result against the CVE JSON 5.1.1 schema, with opis/json-schema
that Composer installs on first use. An overlay adds what the advisory can't
hold, for example credits for people without a GitHub account, or tags:

```json
{"cna": {
    "credits": [{"lang": "en", "value": "Jane Doe", "type": "finder"}],
    "tags": ["unsupported-when-assigned"]
}}
```

Pass it with `--overlay=file.json`. Objects are merged and lists are replaced,
so a list in the overlay must be complete. Read the generated record before
publishing it, especially the description, the affected versions and the
credits. The script warns when the Credits section thanks someone that the
record doesn't credit, like a reporter without a GitHub account. When a GitHub
account has no name, the record credits its login, so give the person's name
with an overlay.

## 5. Keep the record up to date

When something material changes, like a fixed version, a new reference or a
corrected range, update the advisory (4.5.3.1). Then regenerate the record and
publish it again, since `cve publish` updates a published record. The
advisory and the record MUST NOT contradict each other (4.5.2.3).

When a published ID turns out to be wrong, like a duplicate or a flaw that
isn't one, reject it with an explanation (4.5.3.6, 4.5.3.7).

## 6. Answer CVE requests and disputes

People write to security@symfony.com to request a CVE ID or to dispute one of
our decisions. Open a private issue for each message. Our public policy at
https://symfony.com/cna commits us to these delays:

- we answer within 72 hours when someone requests a CVE ID for a vulnerability
  that is already public;
- we acknowledge a dispute within 3 business days, and we decide within 5
  more, or we say that we need more time (4.6);
- the person can escalate to Red Hat when we need more than 15 business days,
  or when they disagree with our decision.

While a dispute that looks legitimate is open, the record gets the `disputed`
tag, with an overlay.
