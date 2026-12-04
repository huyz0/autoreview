"""Replay Symfony HTTP configuration controls and three pinned PHP definitions."""

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
ARCHIVE = "8907ac6244a424b12628b6ee2db5d8cb556243d1"
ARCHIVE_HASH = "8e34b3d29cb295524233e819a4f568c343b2d2a1c7e1160dc8c79de6979de60e"
NATIVE = "php-permissive-cors-wildcard-origin"
PINS = {
    "php-permissive-cors": "php/lang/security",
    "symfony-csrf-protection-disabled": "php/symfony/security/audit",
    "symfony-permissive-cors": "php/symfony/security/audit",
}

SOURCES = {
    "symfony/composer.json": """
{
  "name": "fixtures/preferences",
  "require": {
    "php": "^8.2",
    "symfony/framework-bundle": "6.4.*",
    "symfony/form": "6.4.*",
    "symfony/http-foundation": "6.4.*",
    "symfony/security-csrf": "6.4.*",
    "symfony/twig-bundle": "6.4.*"
  },
  "autoload": {"psr-4": {"App\\\\": "src/"}}
}
""".lstrip(),
    "symfony/config/packages/framework.php": r"""<?php
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;

return static function (ContainerConfigurator $container): void {
    $container->extension('framework', [
        'csrf_protection' => true,
        'session' => true,
    ]);
};
""",
    "symfony/config/packages/test/framework.php": r"""<?php
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;

return static function (ContainerConfigurator $container): void {
    $container->extension('framework', [
        'test' => true,
        'csrf_protection' => false,
    ]);
};
""",
    "symfony/config/packages/prod/framework.php": r"""<?php
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;

return static function (ContainerConfigurator $container): void {
    $container->extension('framework', [
        'csrf_protection' => false,
    ]);
};
""",
    "symfony/src/Controller/AccountController.php": r"""<?php
namespace App\Controller;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\Form\Extension\Core\Type\FormType;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

final class AccountController extends AbstractController
{
    #[Route('/preferences', methods: ['GET', 'POST'])]
    public function store(Request $request): Response
    {
        $options = ['csrf_protection' => false, 'method' => 'POST'];
        $form = $this->createForm(FormType::class, null, $options);
        $form->handleRequest($request);
        if ($form->isSubmitted() && $form->isValid()) {
            $request->getSession()->set('preferences_saved', true);
        }
        return $this->render('preferences.html.twig', ['form' => $form->createView()]);
    }

    #[Route('/preferences/search', methods: ['GET'])]
    public function search(): Response
    {
        $form = $this->createForm(FormType::class, null, [
            'method' => 'GET',
            'csrf_protection' => false,
        ]);
        return $this->render('preferences.html.twig', ['form' => $form->createView()]);
    }

    #[Route('/preferences/verified', methods: ['POST'])]
    public function explicitLocalToken(Request $request): Response
    {
        $form = $this->createForm(FormType::class, null, ['csrf_protection' => false]);
        $form->handleRequest($request);
        if ($form->isSubmitted() && $form->isValid()
            && $this->isCsrfTokenValid('settings', (string) $request->request->get('_token'))) {
            $request->getSession()->set('preferences_saved', true);
        }
        return $this->render('preferences.html.twig', ['form' => $form->createView()]);
    }
}
""",
    "symfony/templates/preferences.html.twig": """<h1>Preferences</h1>
{{ form(form) }}
""",
    "symfony/src/Form/PreferenceType.php": r"""<?php
namespace App\Form;

use Symfony\Component\Form\AbstractType;
use Symfony\Component\OptionsResolver\OptionsResolver;

final class PreferenceType extends AbstractType
{
    public function configureOptions(OptionsResolver $resolver): void
    {
        $disable = false;
        $resolver->setDefaults(['csrf_protection' => $disable, 'method' => 'POST']);
    }
}
""",
    "symfony/src/Form/RestoredType.php": r"""<?php
namespace App\Form;

use Symfony\Component\Form\AbstractType;
use Symfony\Component\OptionsResolver\OptionsResolver;

final class RestoredType extends AbstractType
{
    public function configureOptions(OptionsResolver $resolver): void
    {
        $resolver->setDefaults(['csrf_protection' => false, 'csrf_protection' => true]);
        $resolver->setDefaults(['csrf_protection' => false]);
        $resolver->setDefaults(['csrf_protection' => true]);
    }
}
""",
    "symfony/src/PrivateResponse.php": r"""<?php
namespace App;

use Symfony\Component\HttpFoundation\Response as HttpResponse;

function privateDirect(string $accountDocument): HttpResponse
{
    return new HttpResponse($accountDocument, 200, ['Access-Control-Allow-Origin' => '*']);
}

function privateAliased(string $accountDocument): HttpResponse
{
    $headers = ['ACCESS-CONTROL-ALLOW-ORIGIN' => '*'];
    return new HttpResponse($accountDocument, 200, $headers);
}

function privateHeaderBag(string $accountDocument): HttpResponse
{
    $response = new HttpResponse($accountDocument);
    $response->headers->set('Access-Control-Allow-Origin', '*');
    return $response;
}

function laterOverride(string $accountDocument): HttpResponse
{
    $response = new HttpResponse($accountDocument, 200, ['Access-Control-Allow-Origin' => '*']);
    $response->headers->set('access-control-allow-origin', 'https://app.example.test');
    return $response;
}

function caseOverride(string $accountDocument): HttpResponse
{
    return new HttpResponse($accountDocument, 200, [
        'Access-Control-Allow-Origin' => '*',
        'access-control-allow-origin' => 'https://app.example.test',
    ]);
}

function unrelatedArray(string $accountDocument): HttpResponse
{
    $metadata = ['Access-Control-Allow-Origin' => '*'];
    return new HttpResponse($accountDocument);
}

function dynamicHeader(string $accountDocument, array $runtime): HttpResponse
{
    return new HttpResponse($accountDocument, 200, ['Access-Control-Allow-Origin' => '*', ...$runtime]);
}
""",
    "symfony/src/PublicResponse.php": r"""<?php
namespace App;

use Symfony\Component\HttpFoundation\Response;

function publicStatus(): Response
{
    return new Response('Service status', 200, ['Access-Control-Allow-Origin' => '*']);
}
""",
    "shadowed/composer.json": """{"name":"fixtures/shadowed","require":{"php":"^8.2"}}
""",
    "shadowed/Response.php": r"""<?php
namespace Local;

final class Response
{
    public function __construct(private string $body, private int $status, private array $meta) {}
}

function sameName(): Response
{
    return new Response('Local data', 200, ['Access-Control-Allow-Origin' => '*']);
}
""",
    "stdlib/headers.php": r"""<?php
function publicHeader(): void
{
    \header('Access-Control-Allow-Origin: *');
}
""",
}


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        capture_output=True, check=True, timeout=15,
    ).stdout


def write(repo, path, content):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content.encode() if isinstance(content, str) else content)


def commit(repo, message):
    git(repo, "add", "--all")
    git(repo, "commit", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def pin_sources(repo, upstream):
    records = {}
    for rule, directory in PINS.items():
        stem = f"{directory}/{rule}"
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, "show", f"{PIN}:{stem}.php")
        assert re.findall(rb"^\s*- id: (.+)$", definition, re.MULTILINE) == [rule.encode()]
        path = f"pins/{rule}.php"
        write(repo, path, source)
        markers = {"ruleid": [], "ok": []}
        for index, line in enumerate(source.decode().splitlines(), 1):
            if match := re.fullmatch(rf"\s*//\s*(ruleid|ok):\s*{rule}\s*", line):
                markers[match[1]].append(index + 1)
        records[rule] = {"definition": f"{stem}.yaml", "source": f"{stem}.php", "fixture_path": path,
                         "source_sha256": sha256(source).hexdigest(),
                         "definition_sha256": sha256(definition).hexdigest(), "markers": markers}
    return records


def observe(cli, repo, report, base, head):
    env = dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=NATIVE, XDG_CACHE_HOME=str(report.parent / "cache"))
    process = subprocess.run(
        [cli, "diff", "--static-only", "--base", base, "--head", head, "--expected-head", head,
         "--report-json", report],
        cwd=repo, env=env, capture_output=True, timeout=55,
    )
    assert report.is_file(), process.stderr.decode()
    result = json.loads(report.read_bytes())
    assert result["target"]["commits"] == {"base": base, "head": head}
    coverage = result.get("analysisCoverage", [])
    assert process.returncode == 0 and not coverage, (coverage, process.stderr.decode())
    findings = {}
    for finding in result["findings"]:
        if finding["source"].get("ruleId") == NATIVE:
            own = finding["location"]
            findings.setdefault(own["path"], []).append(own["range"]["startLine"])
    for lines in findings.values():
        lines.sort()
    expected = {"pins/php-permissive-cors.php": [5, 8, 11], "stdlib/headers.php": [4]}
    assert findings == expected, findings
    return findings, coverage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    args = parser.parse_args()
    with args.cli.open("rb") as archive:
        digest = file_digest(archive, "sha256").hexdigest()
    assert digest == ARCHIVE_HASH, digest
    json.loads(SOURCES["symfony/composer.json"])
    with tempfile.TemporaryDirectory(prefix="autoreview-symfony-http-") as folder:
        stage = Path(folder)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        write(repo, "README.md", "Static Symfony HTTP policy fixture matrix\n")
        base = commit(repo, "Fixture baseline")
        pins = pin_sources(repo, args.upstream)
        for path, content in SOURCES.items():
            write(repo, path, content)
        head = commit(repo, "Stage raw pins and owned Symfony application source")
        exact, coverage = observe(args.cli, repo, stage / "report.json", base, head)
    print(json.dumps({"detector_commit": ARCHIVE, "archive_sha256": digest, "semgrep_pin": PIN,
                      "base": base, "head": head, "pins": pins,
                      "controls_sha256": {p: sha256(s.encode()).hexdigest() for p, s in SOURCES.items()},
                      "exact_rule_id": NATIVE, "exact_findings": exact, "analysis_coverage": coverage}, indent=2))


if __name__ == "__main__":
    main()
