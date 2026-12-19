<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl;

use Composer\InstalledVersions;
use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Contracts\Container\Container;
use Illuminate\Support\ServiceProvider;
use VnrLabs\Beehive\AccessControl\Changes\ChangeJournal;
use VnrLabs\Beehive\AccessControl\Console\BootstrapAccessCommand;
use VnrLabs\Beehive\AccessControl\Console\SyncPermissionsCommand;
use VnrLabs\Beehive\PlatformContracts\AuditEntryFactory;
use VnrLabs\Beehive\PlatformContracts\AuditRecorder;
use VnrLabs\Beehive\PlatformContracts\PackageIdentityResolver;
use VnrLabs\Beehive\PlatformContracts\PermissionCatalog;
use VnrLabs\Beehive\PlatformContracts\PermissionDefinitionFactory;

final class AccessControlServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/access-control.php', 'access-control');
        $identity = PackageIdentityResolver::fromManifest(__DIR__.'/../composer.json');
        $permissions = new PermissionDefinitionFactory($identity);
        $this->app->when(ManagementPermissionContributor::class)->needs(PermissionDefinitionFactory::class)
            ->give(static fn (): PermissionDefinitionFactory => $permissions);
        $this->app->tag(ManagementPermissionContributor::class, 'beehive.permissions');
        $this->app->singletonIf(PermissionCatalog::class, static fn (Container $app): PermissionCatalog => new PermissionCatalog(
            static fn (): iterable => $app->tagged('beehive.permissions'),
        ));
        $this->app->singleton('access-control.audit', static fn (Container $app): AuditEntryFactory => new AuditEntryFactory(
            $identity,
            recorder: static fn (): ?AuditRecorder => $app->bound(AuditRecorder::class) ? $app->make(AuditRecorder::class) : null,
        ));
        $this->app->when(ChangeJournal::class)->needs(AuditEntryFactory::class)->give('access-control.audit');
    }

    public function boot(): void
    {
        $this->loadTranslationsFrom(__DIR__.'/../resources/lang', 'access-control');
        $this->loadTranslationsFrom(InstalledVersions::getInstallPath('vnrlabs/platform-contracts').'/lang', 'platform-contracts');
        $this->callAfterResolving(Gate::class, static function (Gate $gate): void {
            foreach ([UserAccessTargetPolicy::READ, UserAccessTargetPolicy::MANAGE_ROLES, UserAccessTargetPolicy::MANAGE_PERMISSIONS] as $ability) {
                if (! $gate->has($ability)) {
                    $gate->define($ability, UserAccessTargetPolicy::class.'@'.$ability);
                }
            }
        });
        if ($this->app->runningInConsole()) {
            $this->publishesMigrations([__DIR__.'/../database/migrations' => database_path('migrations')], 'access-control-migrations');
            $this->commands([SyncPermissionsCommand::class, BootstrapAccessCommand::class]);
        }
    }
}
