<?php

use App\Models\Project;
use App\Models\ProjectDependencies;
use App\Models\User;
use App\Services\DeliveryInbox;
use App\Services\DependencyAudit;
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

test('the project level wins over the team level and the server default', function () {
    $level = fn () => DependencyAudit::level($this->project->fresh());
    expect($level())->toBe('critical');
    config(['laraowl.dependency_audit.alert_level' => 'high']);
    expect($level())->toBe('high');
    $this->project->team->update(['dependency_alert_level' => 'none']);
    expect($level())->toBe('none');
    $this->project->update(['dependency_alert_level' => 'low']);
    expect($level())->toBe('low');
    config(['laraowl.dependency_audit.alert_level' => 'nonsense']);
    $this->project->update(['dependency_alert_level' => null]);
    $this->project->team->update(['dependency_alert_level' => null]);
    expect($level())->toBe('critical');
});

test('a finding below the level is listed without a notification', function (string $severity, ?string $level, int $notices) {
    $this->response['advisories']['livewire/livewire'][0]['severity'] = $severity;
    $this->project->update(['dependency_alert_level' => $level]);
    ($this->report)(['livewire/livewire' => 'v4.4.2']);
    $this->artisan('laraowl:audit-dependencies')->assertSuccessful();
    expect(($this->findings)()->sole()->status)->toBe('open')->and(($this->notices)())->toBe($notices);
})->with([
    ['critical', null, 1], ['high', null, 0], ['low', null, 0],
    ['high', 'high', 1], ['medium', 'high', 0], ['low', 'low', 1], ['critical', 'none', 0],
]);

test('no resolved notification is sent once notifications are off', function () {
    ($this->report)(['livewire/livewire' => 'v4.4.2']);
    $this->artisan('laraowl:audit-dependencies');
    $this->project->update(['dependency_alert_level' => 'none']);
    $this->travel(2)->hours();
    ($this->report)(['livewire/livewire' => 'v4.4.14']);
    $this->artisan('laraowl:audit-dependencies');
    expect(($this->findings)()->sole()->status)->toBe('resolved')->and(($this->notices)())->toBe(1);
});

test('turning the check off closes findings silently and stops sending names', function () {
    $user = User::factory()->create();
    $this->project->update(['team_id' => $user->currentTeam->id]);
    ($this->report)(['livewire/livewire' => 'v4.4.2']);
    $this->artisan('laraowl:audit-dependencies');
    Http::assertSentCount(1);

    $save = fn (array $data) => $this->actingAs($user)->patch(route('projects.update', ['current_team' => $user->currentTeam, 'project' => $this->project]), ['name' => $this->project->name] + $data);
    $save(['dependency_audit_enabled' => '0'])->assertSessionHasNoErrors();
    expect(($this->findings)()->sole()->status)->toBe('resolved')->and(ProjectDependencies::query()->count())->toBe(0);

    ($this->report)(['livewire/livewire' => 'v4.4.2'], project: $this->project->fresh());
    $this->artisan('laraowl:audit-dependencies')->assertSuccessful();
    Http::assertSentCount(1);
    expect(ProjectDependencies::query()->count())->toBe(0)->and(($this->notices)())->toBe(1);

    $save([])->assertSessionHasNoErrors();
    expect($this->project->fresh()->dependency_audit_enabled)->toBeFalse();

    $save(['dependency_audit_enabled' => '1'])->assertSessionHasNoErrors();
    $this->travel(2)->hours();
    ($this->report)(['livewire/livewire' => 'v4.4.2']);
    $this->artisan('laraowl:audit-dependencies');
    expect(($this->findings)()->sole()->status)->toBe('open')->and(($this->notices)())->toBe(2);
});

test('levels are saved on the project and the team', function () {
    $user = User::factory()->create();
    $team = $user->currentTeam;
    $this->project->update(['team_id' => $team->id]);
    $route = route('projects.update', ['current_team' => $team, 'project' => $this->project]);

    $this->actingAs($user)->patch($route, ['name' => $this->project->name, 'dependency_alert_level' => 'none'])->assertSessionHasNoErrors();
    expect($this->project->fresh()->dependency_alert_level)->toBe('none');
    $this->patch($route, ['name' => $this->project->name, 'dependency_alert_level' => ''])->assertSessionHasNoErrors();
    expect($this->project->fresh()->dependency_alert_level)->toBeNull();
    $this->patch($route, ['name' => $this->project->name, 'dependency_alert_level' => 'severe'])->assertSessionHasErrors('dependency_alert_level');

    $this->patch(route('teams.update', $team), ['name' => 'Renamed', 'dependency_alert_level' => 'high'])->assertSessionHasNoErrors();
    expect($team->fresh()->dependency_alert_level)->toBe('high');
    $this->get(route('project.settings', ['current_team' => $team->fresh(), 'project' => $this->project]))
        ->assertInertia(fn ($page) => $page->where('project.dependency_default_level', 'high')->where('project.dependency_audit_enabled', true)->etc());
    $this->get(route('teams.edit', $team->fresh()))
        ->assertInertia(fn ($page) => $page->where('team.dependencyAlertLevel', 'high')->where('dependencyDefaultLevel', 'critical')->etc());
});

test('the security pages show the severity of a finding', function () {
    $user = User::factory()->create();
    $this->project->update(['team_id' => $user->currentTeam->id]);
    $this->response['advisories']['livewire/livewire'][0]['severity'] = 'medium';
    ($this->report)(['livewire/livewire' => 'v4.4.2']);
    $this->artisan('laraowl:audit-dependencies');

    $params = ['current_team' => $user->currentTeam, 'project' => $this->project];
    $this->actingAs($user)->get(route('security', $params))
        ->assertInertia(fn ($page) => $page->where('threats.data.0.priority', 'medium')->etc());
    $this->get(route('security.show', $params + ['hash' => ($this->findings)()->sole()->hash]))
        ->assertInertia(fn ($page) => $page->where('meta.priority', 'medium')->etc());
});
