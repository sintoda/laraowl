<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class ProjectDependencies extends Model
{
    protected $table = 'project_dependencies';

    protected $fillable = ['project_id', 'scope', 'identity', 'service_name', 'environment_name', 'packages', 'last_seen_at'];

    protected $casts = [
        'packages' => 'array',
        'last_seen_at' => 'datetime',
    ];

    public function project(): BelongsTo
    {
        return $this->belongsTo(Project::class);
    }
}
