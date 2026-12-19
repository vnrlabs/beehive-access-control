<?php

declare(strict_types=1);

use Illuminate\Contracts\Console\Kernel;
use Illuminate\Foundation\Application;
use PHPUnit\Framework\TestCase;

abstract class AccessHostTestCase extends TestCase
{
    protected function inHost(Closure $check, ?Closure $configure = null): void
    {
        $app = Application::configure(getcwd())->create();
        $configure?->__invoke($app);
        try {
            $app->make(Kernel::class)->bootstrap();
            $check($app);
        } finally {
            restore_exception_handler();
            restore_error_handler();
        }
    }
}
