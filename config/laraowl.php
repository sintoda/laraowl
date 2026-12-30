<?php

return [
    'quarantine_days' => max(1, (int) env('LARAOWL_QUARANTINE_DAYS', 7)),
    'flow_per_minute' => max(1, (int) env('LARAOWL_FLOW_PER_MINUTE', 600)),
    'flow_retention_days' => max(1, (int) env('LARAOWL_FLOW_RETENTION_DAYS', 90)),
    'otlp' => ['enabled' => env('LARAOWL_OTLP_TRACES', false), 'per_minute' => (int) env('LARAOWL_OTLP_PER_MINUTE', 120)],
    'intake' => [
        'max_bytes' => (int) env('LARAOWL_INGEST_MAX_BYTES', 8388608),
        'max_records' => (int) env('LARAOWL_INGEST_MAX_RECORDS', 1000),
        'max_depth' => (int) env('LARAOWL_INGEST_MAX_DEPTH', 32),
        'redact_keys' => explode(',', (string) env('LARAOWL_REDACT_FIELDS', '')),
    ],
    'scan_anomalies' => env('LARAOWL_SCAN_ANOMALIES', true),
    'queue_warning_size' => (int) env('LARAOWL_QUEUE_WARNING_SIZE', 500),
    'compress_ingest' => env('LARAOWL_COMPRESS_INGEST', true),
    'dashboard_cache_seconds' => (int) env('LARAOWL_DASHBOARD_CACHE_SECONDS', 0),
    'dashboard_cache_store' => env('LARAOWL_DASHBOARD_CACHE_STORE', 'redis'),

    /*
    |--------------------------------------------------------------------------
    | Repository
    |--------------------------------------------------------------------------
    |
    | The GitHub repository new releases are checked against. Forks that cut
    | their own releases should point this at their own repository.
    |
    */

    'repository' => env('LARAOWL_REPOSITORY', 'laraowl/laraowl'),

    /*
    |--------------------------------------------------------------------------
    | Update Checks
    |--------------------------------------------------------------------------
    |
    | LaraOwl periodically asks the GitHub releases API whether a newer version
    | has been published, and shows a banner to team owners when there is one.
    | Disable this to stop the instance from making outbound requests.
    |
    */

    'update_check' => [
        'enabled' => env('LARAOWL_UPDATE_CHECK', true),
        'cache_ttl' => (int) env('LARAOWL_UPDATE_CHECK_TTL', 21600),
        'timeout' => (int) env('LARAOWL_UPDATE_CHECK_TIMEOUT', 10),
    ],

    /*
    |--------------------------------------------------------------------------
    | Dependency Audit
    |--------------------------------------------------------------------------
    |
    | The Composer packages reported by monitored applications are checked
    | against the Packagist security advisories every hour. Package names,
    | including those of private packages, are sent to this endpoint. Versions,
    | project names and other telemetry are not. Point the URL at a mirror or
    | disable the audit to keep names on your own infrastructure.
    |
    | The alert level is the lowest severity that sends a notification: low,
    | medium, high, critical or none. Teams and projects can override it. All
    | findings are listed as issues, whatever the level.
    |
    */

    'dependency_audit' => [
        'enabled' => env('LARAOWL_DEPENDENCY_AUDIT', true),
        'alert_level' => env('LARAOWL_DEPENDENCY_ALERT_LEVEL', 'critical'),
        'url' => env('LARAOWL_DEPENDENCY_AUDIT_URL', 'https://packagist.org/api/security-advisories/'),
        'timeout' => (int) env('LARAOWL_DEPENDENCY_AUDIT_TIMEOUT', 15),
    ],

    /*
    |--------------------------------------------------------------------------
    | Update Binaries
    |--------------------------------------------------------------------------
    |
    | Executables the `laraowl:update` command shells out to. Override these
    | when they are not resolvable on the PATH of the user running the update,
    | for example "/usr/local/bin/composer".
    |
    */

    'binaries' => [
        'git' => env('LARAOWL_GIT_BINARY', 'git'),
        'composer' => env('LARAOWL_COMPOSER_BINARY', 'composer'),
        'npm' => env('LARAOWL_NPM_BINARY', 'npm'),
    ],

];
