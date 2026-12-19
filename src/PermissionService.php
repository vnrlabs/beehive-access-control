<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl;

use Illuminate\Contracts\Auth\Access\Gate;
use InvalidArgumentException;
use LogicException;
use Spatie\Permission\Models\Permission;
use VnrLabs\Beehive\AccessControl\Changes\ChangeJournal;
use VnrLabs\Beehive\AccessControl\Changes\ChangePlan;
use VnrLabs\Beehive\AccessControl\Changes\ChangeResult;
use VnrLabs\Beehive\PlatformContracts\PermissionCatalog;
use VnrLabs\Beehive\PlatformContracts\PermissionDefinition;

final readonly class PermissionService
{
    public function __construct(
        private Gate $gate,
        private PermissionCatalog $catalog,
        private PermissionGrants $grants,
        private ChangeJournal $journal,
        private InstalledPackages $packages,
    ) {}

    /** @return list<PermissionDefinition> */
    public function definitions(): array
    {
        $this->gate->authorize(AccessPermissions::PERMISSION_READ);

        return array_values($this->catalog->discover());
    }

    public function definition(string $key): ?PermissionDefinition
    {
        $this->gate->authorize(AccessPermissions::PERMISSION_READ);

        return $this->catalog->discover()[$key] ?? null;
    }

    /** @return array<string, list<PermissionDefinition>> */
    public function groupedDefinitions(): array
    {
        $grouped = [];
        foreach ($this->definitions() as $definition) {
            $grouped[$definition->groupKey ?? ''][] = $definition;
        }

        return $grouped;
    }

    /** @return list<string> */
    public function obsolete(): array
    {
        $this->gate->authorize(AccessPermissions::PERMISSION_READ);

        return $this->grants->query()->whereNotIn('name', array_keys($this->catalog->discover()))
            ->pluck('name')->sort(SORT_STRING)->values()->all();
    }

    /** @return list<PermissionStatus> */
    public function catalogue(): array
    {
        $this->gate->authorize(AccessPermissions::PERMISSION_READ);
        $definitions = $this->catalog->discover();
        $persisted = $this->grants->query()->pluck('package_name', 'name')->all();
        $packages = $this->packages->names();
        $keys = array_keys($definitions + $persisted);
        sort($keys, SORT_STRING);

        $result = [];
        foreach ($keys as $key) {
            $definition = $definitions[$key] ?? null;
            $owner = $definition === null ? ($persisted[$key] ?? null) : $definition->packageName;
            $status = $definition === null ? 'obsolete' : (array_key_exists($key, $persisted) ? 'active' : 'unsynchronized');
            $installation = $owner === null ? 'unknown' : (isset($packages[$owner]) ? 'installed' : 'absent');
            $result[] = new PermissionStatus($key, $definition, $owner, $status, $installation);
        }

        return $result;
    }

    public function removeObsolete(string $name): void
    {
        $this->gate->authorize(AccessPermissions::PERMISSION_DELETE);
        $this->journal->run((new Permission)->getConnection(), function () use ($name): ChangePlan {
            $catalog = $this->catalog->discover();
            $permission = $this->grants->query()->where('name', $name)->lockForUpdate()->first()
                ?? throw new InvalidArgumentException('access-control::access.permission_not_found');
            if (isset($catalog[$permission->name])) {
                throw new InvalidArgumentException('access-control::access.permission_active');
            }
            $id = (string) $permission->getKey();

            return new ChangePlan('access-control.permission.delete-obsolete', 'permission.deleted', 'permission', $id, ['name' => $permission->name], [], static function () use ($permission, $id): ChangeResult {
                if (! $permission->delete()) {
                    throw new LogicException('access-control::access.change_not_persisted');
                }

                return new ChangeResult($id, []);
            });
        });
    }
}
