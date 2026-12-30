<?php

namespace App\Services;

use App\Models\Issue;
use App\Models\IssueAlert;
use App\Models\Project;
use App\Models\ProjectDependencies;
use App\Models\Record;
use App\Models\Team;
use App\Support\Version;
use Composer\Semver\Semver;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Throwable;

/**
 * Checks the Composer packages reported by monitored applications against the
 * Packagist security advisories, the same source `composer audit` uses.
 */
final class DependencyAudit
{
    public const HASH_PREFIX = 'dependency:';

    /**
     * Clients report hourly. Servers of one environment that run different
     * lock files stay visible side by side; a replaced lock file drops out
     * once it has missed a report.
     */
    private const ACTIVE_MINUTES = 90;

    private const MAX_PACKAGES = 2000;

    /** Lowest severity that sends a notification. `none` sends nothing. */
    public const LEVELS = ['low', 'medium', 'high', 'critical', 'none'];

    public function enabled(): bool
    {
        return (bool) config('laraowl.dependency_audit.enabled');
    }

    public static function defaultLevel(?Team $team = null): string
    {
        foreach ([$team?->dependency_alert_level, config('laraowl.dependency_audit.alert_level')] as $level) {
            if (in_array($level, self::LEVELS, true)) {
                return $level;
            }
        }

        return 'critical';
    }

    public static function level(Project $project): string
    {
        return in_array($project->dependency_alert_level, self::LEVELS, true)
            ? $project->dependency_alert_level
            : self::defaultLevel($project->team);
    }

    /**
     * Forget the packages of a project that is no longer checked and close its
     * findings without notifying anyone: nothing was fixed.
     */
    public function stop(Project $project): void
    {
        DB::transaction(function () use ($project) {
            ProjectDependencies::query()->where('project_id', $project->id)->delete();
            $project->issues()->where('hash', 'like', self::HASH_PREFIX.'%')->where('status', 'open')->get()
                ->each(function (Issue $issue) {
                    IssueAlert::query()->where('issue_id', $issue->id)->delete();
                    app(IssueService::class)->updateIssue($issue, ['status' => 'resolved']);
                    $issue->activities()->create(['type' => 'status_change', 'content' => 'Closed because dependency checks were turned off for this project.']);
                });
        }, 3);
    }

    /**
     * Remember the packages of a `security-audit` record.
     */
    public function snapshot(Project $project, Record $record): void
    {
        if ($project->dependency_audit_enabled === false) {
            return;
        }

        $packages = $this->packages($record->payload['payload']['dependencies']['packages'] ?? null);
        if ($packages === []) {
            return;
        }

        $scope = hash('sha256', json_encode([$record->service_name, $record->environment_name]));
        ProjectDependencies::query()->upsert([[
            'project_id' => $project->id,
            'scope' => $scope,
            'identity' => hash('sha256', $scope.json_encode($packages)),
            'service_name' => $record->service_name,
            'environment_name' => $record->environment_name,
            'packages' => json_encode($packages),
            'last_seen_at' => now(),
        ]], ['project_id', 'identity'], ['last_seen_at']);
    }

    /**
     * Audit every project. Returns the number of open findings, or null when
     * the advisories could not be fetched. Issues are left untouched then: no
     * answer is not the same as no vulnerabilities.
     */
    public function scan(): ?int
    {
        $projects = Project::query()->where('dependency_audit_enabled', true);
        $names = [];
        foreach (ProjectDependencies::query()->whereIn('project_id', (clone $projects)->select('id'))->select('id', 'packages')->lazyById(100) as $snapshot) {
            $names += array_fill_keys(array_keys($snapshot->packages), true);
        }

        $advisories = $this->advisories(array_keys($names));
        if ($advisories === null) {
            return null;
        }

        $findings = 0;
        foreach ($projects->with('team')->whereIn('id', ProjectDependencies::query()->select('project_id'))->lazyById(50) as $project) {
            $findings += DB::transaction(fn (): int => $this->sync($project, $advisories), 3);
        }

        return $findings;
    }

    /**
     * @param  array<string, list<array<string, mixed>>>  $advisories
     */
    private function sync(Project $project, array $advisories): int
    {
        $current = [];
        foreach ($this->activeSnapshots($project)->groupBy('scope') as $scope => $snapshots) {
            foreach ($this->findings($snapshots, $advisories) as $id => $finding) {
                $hash = self::HASH_PREFIX.hash('sha256', $scope.'|'.$id);
                $current[] = $hash;
                $this->report($project, $hash, $finding, $snapshots->first()->environment_name);
            }
        }

        $project->issues()->where('hash', 'like', self::HASH_PREFIX.'%')->where('status', 'open')
            ->whereNotIn('hash', $current)->get()
            ->each(fn (Issue $issue) => app(IssueService::class)->updateIssue($issue, ['status' => 'resolved']));

        return count($current);
    }

    /**
     * The lock files in use, measured against the latest report of their
     * environment so an application that went silent keeps its findings.
     *
     * @return Collection<int, ProjectDependencies>
     */
    private function activeSnapshots(Project $project): Collection
    {
        [$active, $replaced] = ProjectDependencies::query()->where('project_id', $project->id)->orderByDesc('last_seen_at')->get()
            ->groupBy('scope')
            ->flatMap(fn (Collection $rows) => $rows->map(fn (ProjectDependencies $row) => [
                $row, $row->last_seen_at->gte($rows->first()->last_seen_at->copy()->subMinutes(self::ACTIVE_MINUTES)),
            ]))
            ->partition(fn (array $row) => $row[1]);

        if ($replaced->isNotEmpty()) {
            ProjectDependencies::query()->whereKey($replaced->map(fn (array $row) => $row[0]->id)->all())->delete();
        }

        return $active->map(fn (array $row) => $row[0])->values();
    }

    /**
     * @param  Collection<int, ProjectDependencies>  $snapshots
     * @param  array<string, list<array<string, mixed>>>  $advisories
     * @return array<string, array{package: string, versions: list<string>, advisory: array<string, mixed>}>
     */
    private function findings(Collection $snapshots, array $advisories): array
    {
        $findings = [];
        foreach ($snapshots as $snapshot) {
            foreach ($snapshot->packages as $package => $version) {
                foreach ($advisories[$package] ?? [] as $advisory) {
                    if (! $this->affects($advisory, $version)) {
                        continue;
                    }
                    $id = $package.'|'.$advisory['advisoryId'];
                    $findings[$id] ??= ['package' => $package, 'versions' => [], 'advisory' => $advisory];
                    if (! in_array($version, $findings[$id]['versions'], true)) {
                        $findings[$id]['versions'][] = $version;
                    }
                }
            }
        }

        return $findings;
    }

    private function affects(array $advisory, string $version): bool
    {
        try {
            return Semver::satisfies($version, $advisory['affectedVersions']);
        } catch (Throwable) {
            // Branch names and malformed ranges cannot be compared.
            return false;
        }
    }

    /**
     * @param  array{package: string, versions: list<string>, advisory: array<string, mixed>}  $finding
     */
    private function report(Project $project, string $hash, array $finding, ?string $environment): void
    {
        $advisory = $finding['advisory'];
        $text = static fn (string $key): string => is_string($advisory[$key] ?? null) ? trim($advisory[$key]) : '';
        $installed = $finding['package'].' '.implode(', ', $finding['versions']);
        $reference = $text('cve') ?: ($text('remoteId') ?: $text('advisoryId'));
        $severity = strtolower($text('severity'));

        $issue = $project->issues()->firstOrNew(['hash' => $hash]);
        $reopened = $issue->exists && $issue->status === 'resolved';
        $issue->fill([
            'type' => 'security',
            'title' => mb_substr($installed.' · '.$text('title'), 0, 250),
            'message' => mb_substr(implode("\n", array_filter([
                $text('title').' ('.$reference.')',
                'Installed: '.$installed.($environment ? ' in '.$environment : ''),
                'Affected versions: '.$text('affectedVersions'),
                $text('link'),
            ])), 0, 2000),
            'last_seen_at' => now(),
        ]);
        if (! $issue->manual_priority) {
            $issue->priority = in_array($severity, ['low', 'medium', 'high', 'critical'], true) ? $severity : 'medium';
        }
        if (! $issue->exists || $reopened) {
            $issue->status = 'open';
            $issue->resolved_at = null;
            $issue->first_seen_at ??= now();
            $issue->occurrences_count++;
            $issue->episode_count = 1;
            $issue->regressions += $reopened ? 1 : 0;
        }
        $new = ! $issue->exists;
        $issue->save();

        if ($reopened) {
            $issue->activities()->create(['type' => 'regression', 'content' => 'Reopened: the installed version is still affected.']);
        }
        if ($new || $reopened) {
            $issue->alertEnvironment = $environment;
            app(AlertService::class)->notifyVulnerableDependency($issue);
        }
    }

    /**
     * @param  list<string>  $names
     * @return array<string, list<array<string, mixed>>>|null
     */
    private function advisories(array $names): ?array
    {
        $advisories = [];
        foreach (array_chunk($names, 500) as $chunk) {
            try {
                $response = Http::asForm()->acceptJson()
                    ->withUserAgent('LaraOwl/'.Version::current())
                    ->timeout((int) config('laraowl.dependency_audit.timeout'))
                    ->retry(2, 500, throw: false)
                    ->post((string) config('laraowl.dependency_audit.url'), ['packages' => $chunk]);
                $found = $response->successful() ? $response->json('advisories') : null;
            } catch (Throwable $e) {
                Log::warning('Dependency audit failed: '.$e->getMessage());

                return null;
            }
            if (! is_array($found)) {
                Log::warning('Dependency audit failed.', ['status' => $response->status()]);

                return null;
            }

            foreach ($found as $package => $rows) {
                $advisories[strtolower((string) $package)] = array_values(array_filter((array) $rows, static fn ($row) => is_array($row)
                    && is_string($row['advisoryId'] ?? null) && is_string($row['affectedVersions'] ?? null)));
            }
        }

        return $advisories;
    }

    /**
     * @return array<string, string>
     */
    private function packages(mixed $reported): array
    {
        $packages = [];
        foreach (is_array($reported) ? $reported : [] as $name => $version) {
            if (is_string($name) && is_string($version) && strlen($name) <= 255 && strlen($version) <= 255
                && preg_match('~^[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*$~iD', $name)) {
                $packages[strtolower($name)] = $version;
            }
            if (count($packages) >= self::MAX_PACKAGES) {
                break;
            }
        }
        ksort($packages);

        return $packages;
    }
}
