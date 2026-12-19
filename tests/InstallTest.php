<?php

declare(strict_types=1);

use Composer\InstalledVersions;
use Illuminate\Foundation\Application;
use VnrLabs\Beehive\AccessControl\AccessControlServiceProvider;
use VnrLabs\Beehive\PlatformContracts\AuditRecorder;

require_once __DIR__.'/AccessHostTestCase.php';

final class InstallTest extends AccessHostTestCase
{
    public function test_standalone_host_discovers_the_package_without_database_or_optional_modules(): void
    {
        $this->inHost(function (Application $app): void {
            $packages = array_values(array_filter(InstalledVersions::getInstalledPackages(), static fn (string $name): bool => str_starts_with($name, 'vnrlabs/')));
            sort($packages);
            self::assertSame(['vnrlabs/access-control', 'vnrlabs/platform-contracts', 'vnrlabs/platform-hook-contracts'], $packages);
            self::assertTrue(version_compare(InstalledVersions::getVersion('spatie/laravel-permission'), '8.6.1', '>='));
            self::assertCount(1, $app->getProviders(AccessControlServiceProvider::class));
            self::assertSame('web', $app['config']->get('access-control.guard'));
            self::assertSame('Review the Access Control configuration.', $app['translator']->get('access-control::access.invalid_configuration'));
            self::assertFalse($app->bound(AuditRecorder::class));
            $app['config']->set(['database.default' => 'sqlite', 'database.connections.sqlite.database' => ':memory:']);
            self::assertSame([], $app['db']->connection()->getSchemaBuilder()->getTableListing());
        });
    }
}
