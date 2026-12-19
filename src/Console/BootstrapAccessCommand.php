<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl\Console;

use Illuminate\Console\Command;
use VnrLabs\Beehive\AccessControl\BootstrapAccess;

final class BootstrapAccessCommand extends Command
{
    protected $signature = 'platform:access:bootstrap {--user-id=}';

    public function handle(BootstrapAccess $bootstrap): int
    {
        $bootstrap->run((string) $this->option('user-id'));
        $this->info(__('access-control::access.bootstrap_complete'));

        return self::SUCCESS;
    }
}
