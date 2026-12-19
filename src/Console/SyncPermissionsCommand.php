<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl\Console;

use Illuminate\Console\Command;
use VnrLabs\Beehive\AccessControl\PermissionSync;

final class SyncPermissionsCommand extends Command
{
    protected $signature = 'platform:permissions:sync';

    public function handle(PermissionSync $permissions): int
    {
        $result = $permissions->sync();
        $this->info(__('access-control::access.sync_complete', ['count' => $result['created']]));
        foreach ($result['obsolete'] as $key) {
            $this->warn(__('access-control::access.obsolete_retained', ['key' => $key]));
        }

        return self::SUCCESS;
    }
}
