<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl;

use LogicException;
use Spatie\Permission\Models\Permission;
use VnrLabs\Beehive\PlatformContracts\PermissionCatalog;

/** @internal Trusted deployment operation. */
final readonly class PermissionSync
{
    public function __construct(private PermissionCatalog $catalog, private PermissionEnvironment $environment) {}

    /** @return array{created: int, obsolete: list<string>} */
    public function sync(): array
    {
        $definitions = $this->catalog->discover();
        $guard = $this->environment->guard();

        return (new Permission)->getConnection()->transaction(static function () use ($definitions, $guard): array {
            $created = 0;
            foreach ($definitions as $key => $definition) {
                $permission = Permission::query()->firstOrCreate(['name' => $key, 'guard_name' => $guard]);
                if (! $permission->exists) {
                    throw new LogicException('access-control::access.change_not_persisted');
                }
                if ($definition->packageName !== null && $permission->package_name !== $definition->packageName
                    && ! $permission->forceFill(['package_name' => $definition->packageName])->save()) {
                    throw new LogicException('access-control::access.change_not_persisted');
                }
                $created += (int) $permission->wasRecentlyCreated;
            }

            $existing = Permission::query()->where('guard_name', $guard)->orderBy('name')->pluck('name')->all();

            return ['created' => $created, 'obsolete' => array_values(array_diff($existing, array_keys($definitions)))];
        });
    }
}
