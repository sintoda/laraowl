<?php

namespace App\Console\Commands;

use App\Services\DependencyAudit;
use Illuminate\Console\Command;

final class AuditDependencies extends Command
{
    protected $signature = 'laraowl:audit-dependencies';

    protected $description = 'Check the Composer packages of monitored applications for known vulnerabilities';

    public function handle(DependencyAudit $audit): int
    {
        if (! $audit->enabled()) {
            $this->components->info('Dependency auditing is disabled.');

            return self::SUCCESS;
        }

        $findings = $audit->scan();
        if ($findings === null) {
            $this->components->error('The security advisories could not be fetched. Existing issues were left unchanged.');

            return self::FAILURE;
        }

        $this->components->info($findings === 0 ? 'No vulnerable dependencies found.' : "Vulnerable dependencies found: {$findings}.");

        return self::SUCCESS;
    }
}
