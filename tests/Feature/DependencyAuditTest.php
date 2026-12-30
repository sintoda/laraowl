<?php

use App\Models\Project;
use App\Models\ProjectDependencies;
use App\Services\DeliveryInbox;
use App\Services\IssueService;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;

beforeEach(function () {
    Http::preventStrayRequests();
    $this->project = Project::factory()->create();
    $this->project->alertRules()->create(['name' => 'Dependencies', 'event_type' => 'vulnerable_dependency', 'is_enabled' => true, 'settings' => []]);
    $this->report = fn (array $packages, string $environment = 'production', ?Project $project = null) => app(DeliveryInbox::class)
        ->accept($project ?? $this->project, [[
            't' => 'security-audit', 'v' => 1, 'environment' => $environment, 'service_name' => 'shop',
            'payload' => ['dependencies' => ['count' => count($packages), 'packages' => $packages]],
        ]]);
    $this->response = ['advisories' => ['livewire/livewire' => [[
        'advisoryId' => 'PKSA-knp3-g5f8-1pwv', 'packageName' => 'livewire/livewire', 'remoteId' => 'GHSA-cj62-77f8-5j8p',
        'title' => 'Livewire remote code execution via paginated components',
        'link' => 'https://github.com/livewire/livewire/security/advisories/GHSA-cj62-77f8-5j8p',
        'cve' => null, 'affectedVersions' => '>=4.3.2,<4.4.14', 'severity' => 'critical',
    ]]]];
    Http::fake(['packagist.org/*' => fn () => $this->response === null ? Http::response('', 503) : Http::response($this->response)]);
    $this->findings = fn () => $this->project->issues()->where('hash', 'like', 'dependency:%');
    $this->notices = fn () => DB::table('alert_deliveries')->where('transport', 'inbox')->where('category', 'vulnerable_dependency')->count();
});

test('an affected package opens one critical issue and alerts once', function () {
    ($this->report)(['livewire/livewire' => 'v4.4.2', 'laravel/framework' => 'v13.7.0']);
    $this->artisan('laraowl:audit-dependencies')->assertSuccessful();
    $this->artisan('laraowl:audit-dependencies')->assertSuccessful();

    $issue = ($this->findings)()->sole();
    expect($issue->type)->toBe('security')->and($issue->priority)->toBe('critical')->and($issue->status)->toBe('open')
        ->and($issue->title)->toContain('livewire/livewire v4.4.2')
        ->and($issue->message)->toContain('GHSA-cj62-77f8-5j8p', '>=4.3.2,<4.4.14', 'production')
        ->and(($this->notices)())->toBe(1);
});

test('only package names leave the server', function () {
    ($this->report)(['livewire/livewire' => 'v4.4.2', 'not a package' => '1.0']);
    $this->artisan('laraowl:audit-dependencies');
    Http::assertSent(fn ($request) => $request->method() === 'POST' && $request->data() === ['packages' => ['livewire/livewire']]);
});

test('patched, unaffected and branch versions are not reported', function (string $version) {
    ($this->report)(['livewire/livewire' => $version]);
    $this->artisan('laraowl:audit-dependencies')->assertSuccessful();
    expect(($this->findings)()->count())->toBe(0);
})->with(['v4.4.14', 'v3.8.12', 'dev-main', 'nonsense']);

test('an update resolves the issue and a rollback reopens it', function () {
    ($this->report)(['livewire/livewire' => 'v4.4.2']);
    $this->artisan('laraowl:audit-dependencies');
    $this->travel(2)->hours();
    ($this->report)(['livewire/livewire' => 'v4.4.14']);
    $this->artisan('laraowl:audit-dependencies');
    expect(($this->findings)()->sole()->status)->toBe('resolved');

    $this->travel(2)->hours();
    ($this->report)(['livewire/livewire' => 'v4.4.2']);
    $this->artisan('laraowl:audit-dependencies');
    expect(($this->findings)()->sole())->status->toBe('open')->regressions->toEqual(1);
    expect(($this->notices)())->toBe(3);
});

test('a server that still runs the old lock file keeps the issue open', function () {
    ($this->report)(['livewire/livewire' => 'v4.4.2']);
    ($this->report)(['livewire/livewire' => 'v4.4.14']);
    $this->artisan('laraowl:audit-dependencies');
    expect(($this->findings)()->sole()->status)->toBe('open');
    expect(ProjectDependencies::query()->count())->toBe(2);
});

test('silence and failed lookups never resolve an issue', function () {
    ($this->report)(['livewire/livewire' => 'v4.4.2']);
    $this->artisan('laraowl:audit-dependencies');
    $this->travel(3)->days();
    $this->artisan('laraowl:audit-dependencies')->assertSuccessful();
    expect(($this->findings)()->sole()->status)->toBe('open');

    foreach ([null, ['message' => 'unexpected']] as $response) {
        $this->response = $response;
        $this->artisan('laraowl:audit-dependencies')->assertFailed();
        expect(($this->findings)()->sole()->status)->toBe('open');
    }
});

test('ignored issues stay ignored', function () {
    ($this->report)(['livewire/livewire' => 'v4.4.2']);
    $this->artisan('laraowl:audit-dependencies');
    app(IssueService::class)->updateIssue(($this->findings)()->sole(), ['status' => 'ignored']);
    $this->artisan('laraowl:audit-dependencies');
    expect(($this->findings)()->sole()->status)->toBe('ignored')->and(($this->notices)())->toBe(1);
});

test('environments and projects are reported separately', function () {
    $other = Project::factory()->create();
    ($this->report)(['livewire/livewire' => 'v4.4.2']);
    ($this->report)(['livewire/livewire' => 'v4.4.2'], 'staging');
    ($this->report)(['livewire/livewire' => 'v4.4.14'], 'production', $other);
    $this->artisan('laraowl:audit-dependencies');
    expect(($this->findings)()->count())->toBe(2)->and($other->issues()->where('hash', 'like', 'dependency:%')->count())->toBe(0);
});

test('a new advisory is found without a new report from the application', function () {
    $response = $this->response;
    $this->response = ['advisories' => []];
    ($this->report)(['livewire/livewire' => 'v4.4.2']);
    $this->artisan('laraowl:audit-dependencies');
    expect(($this->findings)()->count())->toBe(0);
    $this->response = $response;
    $this->artisan('laraowl:audit-dependencies');
    expect(($this->findings)()->count())->toBe(1);
});

test('the audit can be disabled', function () {
    config(['laraowl.dependency_audit.enabled' => false]);
    ($this->report)(['livewire/livewire' => 'v4.4.2']);
    $this->artisan('laraowl:audit-dependencies')->assertSuccessful();
    Http::assertNothingSent();
});

test('the migration adds a rule to existing projects with their exception destinations', function () {
    $migration = require database_path('migrations/2026_12_30_100000_create_project_dependencies_table.php');
    $migration->down();
    $target = $this->project->integrations()->create(['type' => 'webhook', 'name' => 'Ops', 'data' => ['url' => 'https://fixture.invalid'], 'is_enabled' => true]);
    $this->project->alertRules()->create(['name' => 'Exceptions', 'event_type' => 'new_exception', 'is_enabled' => true, 'settings' => []])
        ->integrations()->attach($target);
    $migration->up();
    expect($this->project->alertRules()->where('event_type', 'vulnerable_dependency')->sole()->integrations()->sole()->id)->toEqual($target->id);
});
