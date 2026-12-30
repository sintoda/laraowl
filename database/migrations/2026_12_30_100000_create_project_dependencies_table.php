<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('project_dependencies', function (Blueprint $table) {
            $table->id();
            $table->foreignId('project_id')->constrained()->cascadeOnDelete();
            $table->char('scope', 64);
            $table->char('identity', 64);
            $table->string('service_name', 128)->nullable();
            $table->string('environment_name', 64)->nullable();
            $table->json('packages');
            $table->timestamp('last_seen_at');
            $table->timestamps();
            $table->unique(['project_id', 'identity']);
            $table->index(['project_id', 'scope', 'last_seen_at']);
        });

        // Existing projects get the same rule as new ones, on the destinations they already use for exceptions.
        DB::table('projects')->select('id')->chunkById(100, function ($projects) {
            foreach ($projects as $project) {
                $rule = DB::table('alert_rules')->insertGetId([
                    'project_id' => $project->id, 'name' => 'Vulnerable dependency', 'event_type' => 'vulnerable_dependency',
                    'settings' => '{}', 'is_enabled' => true, 'created_at' => now(), 'updated_at' => now(),
                ]);
                $targets = DB::table('alert_rule_integration')
                    ->join('alert_rules', 'alert_rules.id', '=', 'alert_rule_integration.alert_rule_id')
                    ->where('alert_rules.project_id', $project->id)->where('alert_rules.event_type', 'new_exception')
                    ->where('alert_rules.is_enabled', true)->distinct()->pluck('integration_id');
                foreach ($targets as $target) {
                    DB::table('alert_rule_integration')->insert(['alert_rule_id' => $rule, 'integration_id' => $target]);
                }
            }
        });
    }

    public function down(): void
    {
        DB::table('alert_rules')->where('event_type', 'vulnerable_dependency')->delete();
        Schema::dropIfExists('project_dependencies');
    }
};
