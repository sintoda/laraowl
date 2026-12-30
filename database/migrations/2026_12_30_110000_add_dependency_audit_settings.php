<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        // A null level inherits: project, then team, then config.
        Schema::table('teams', function (Blueprint $table) {
            $table->string('dependency_alert_level', 16)->nullable();
        });
        Schema::table('projects', function (Blueprint $table) {
            $table->boolean('dependency_audit_enabled')->default(true);
            $table->string('dependency_alert_level', 16)->nullable();
        });
    }

    public function down(): void
    {
        Schema::table('projects', function (Blueprint $table) {
            $table->dropColumn(['dependency_audit_enabled', 'dependency_alert_level']);
        });
        Schema::table('teams', function (Blueprint $table) {
            $table->dropColumn('dependency_alert_level');
        });
    }
};
