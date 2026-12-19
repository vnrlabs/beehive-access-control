<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Auth\User;
use Spatie\Permission\PermissionRegistrar;
use Spatie\Permission\Traits\HasRoles;

final class NativeHost
{
    public static function install(Application $app, bool $uuid = false, bool $customTables = false): Migration
    {
        $account = $uuid ? UuidAccount::class : AccessAccount::class;
        $app['config']->set([
            'app.key' => 'base64:'.base64_encode(str_repeat('a', 32)),
            'database.default' => 'sqlite',
            'database.connections.sqlite.database' => ':memory:',
            'cache.default' => 'array',
            'permission.cache.store' => 'array',
            'session.driver' => 'array',
            'auth.defaults.guard' => 'web',
            'auth.guards.web' => ['driver' => 'session', 'provider' => 'fixture'],
            'auth.guards.bearer' => ['driver' => 'fixture-bearer', 'provider' => 'fixture'],
            'auth.providers.fixture' => ['driver' => 'eloquent', 'model' => $account],
        ]);
        if ($customTables) {
            $app['config']->set('permission.table_names', array_map(static fn (string $name): string => 'fixture_'.$name, $app['config']->get('permission.table_names')));
        }
        $app->make(PermissionRegistrar::class)->initializeCache();
        $app['auth']->viaRequest('fixture-bearer', static fn (): ?User => $account::query()->first());
        $app['db']->connection()->getSchemaBuilder()->create('fixture_accounts', static function ($table) use ($uuid): void {
            $uuid ? $table->uuid('id')->primary() : $table->id();
        });
        $stub = getcwd().'/vendor/spatie/laravel-permission/database/migrations/create_permission_tables.php.stub';
        if (! $uuid) {
            $migration = require $stub;
        } else {
            $file = tempnam(sys_get_temp_dir(), 'permission-migration');
            try {
                $native = file_get_contents($stub);
                $adapted = str_replace("unsignedBigInteger(\$columnNames['model_morph_key'])", "uuid(\$columnNames['model_morph_key'])", $native, $count);
                if ($count !== 2) {
                    throw new RuntimeException('Unexpected native morph columns.');
                }
                file_put_contents($file, $adapted);
                $migration = require $file;
            } finally {
                unlink($file);
            }
        }
        $migration->up();
        $ownership = require __DIR__.'/../../database/migrations/2026_12_12_000000_add_package_name_to_permissions.php';
        $ownership->up();

        return $migration;
    }
}

class AccessAccount extends User
{
    use HasRoles;

    protected $table = 'fixture_accounts';

    protected $guarded = [];

    public $timestamps = false;

    public function guardName(): string
    {
        return 'web';
    }
}

final class UuidAccount extends AccessAccount
{
    protected $keyType = 'string';

    public $incrementing = false;
}
