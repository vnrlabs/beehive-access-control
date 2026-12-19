<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl;

use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Database\UniqueConstraintViolationException;
use InvalidArgumentException;
use LogicException;
use Spatie\Permission\Models\Role;
use VnrLabs\Beehive\AccessControl\Changes\ChangeJournal;
use VnrLabs\Beehive\AccessControl\Changes\ChangePlan;
use VnrLabs\Beehive\AccessControl\Changes\ChangeResult;

final readonly class RoleService
{
    public function __construct(
        private Gate $gate,
        private RoleStore $roles,
        private PermissionEnvironment $environment,
        private ChangeJournal $journal,
        private PermissionGrants $grants,
    ) {}

    /** @return list<RoleData> */
    public function list(): array
    {
        $this->gate->authorize(AccessPermissions::ROLE_READ);

        return $this->roles->query()->orderBy('name')->get()->map(RoleData::fromRole(...))->all();
    }

    public function get(int $id): RoleData
    {
        $this->gate->authorize(AccessPermissions::ROLE_READ);

        return RoleData::fromRole($this->roles->find($id));
    }

    public function create(string $name): RoleData
    {
        $this->gate->authorize(AccessPermissions::ROLE_CREATE);
        $name = RoleStore::name($name);
        $guard = $this->environment->guard();

        return $this->journal->run((new Role)->getConnection(), function () use ($name, $guard): ChangePlan {
            $this->assertAvailable($name);

            return new ChangePlan('access-control.role.create', 'role.created', 'role', null, [], ['name' => $name], static function () use ($name, $guard): ChangeResult {
                try {
                    $role = Role::query()->create(['name' => $name, 'guard_name' => $guard]);
                } catch (UniqueConstraintViolationException $failure) {
                    throw new InvalidArgumentException('access-control::access.role_conflict', previous: $failure);
                }
                if (! $role->exists) {
                    throw new LogicException('access-control::access.change_not_persisted');
                }

                return new ChangeResult((string) $role->getKey(), ['name' => $role->name], RoleData::fromRole($role));
            });
        });
    }

    public function rename(int $id, string $name): void
    {
        $this->gate->authorize(AccessPermissions::ROLE_UPDATE);
        $name = RoleStore::name($name);

        $this->journal->run((new Role)->getConnection(), function () use ($id, $name): ChangePlan {
            $role = $this->roles->find($id, lock: true);
            if ($role->name !== $name) {
                $this->assertAvailable($name);
            }

            return new ChangePlan('access-control.role.rename', 'role.renamed', 'role', (string) $id, ['name' => $role->name], ['name' => $name], static function () use ($role, $id, $name): ChangeResult {
                try {
                    $role->update(['name' => $name]);
                } catch (UniqueConstraintViolationException $failure) {
                    throw new InvalidArgumentException('access-control::access.role_conflict', previous: $failure);
                }

                return new ChangeResult((string) $id, ['name' => $role->fresh()->name]);
            });
        });
    }

    public function delete(int $id): void
    {
        $this->gate->authorize(AccessPermissions::ROLE_DELETE);
        $this->journal->run((new Role)->getConnection(), function () use ($id): ChangePlan {
            $role = $this->roles->find($id, lock: true);

            return new ChangePlan('access-control.role.delete', 'role.deleted', 'role', (string) $id, ['name' => $role->name], [], static function () use ($role, $id): ChangeResult {
                if (! $role->delete()) {
                    throw new LogicException('access-control::access.change_not_persisted');
                }

                return new ChangeResult((string) $id, []);
            });
        });
    }

    /** @return list<string> */
    public function permissions(int $id): array
    {
        $this->gate->authorize(AccessPermissions::ROLE_READ);

        return $this->grants->direct($this->roles->find($id));
    }

    /** @param list<string> $permissions */
    public function assignPermissions(int $id, array $permissions): void
    {
        $this->changePermissions($id, GrantChange::Assign, $permissions);
    }

    /** @param list<string> $permissions */
    public function removePermissions(int $id, array $permissions): void
    {
        $this->changePermissions($id, GrantChange::Remove, $permissions);
    }

    /** @param list<string> $permissions */
    public function replacePermissions(int $id, array $permissions): void
    {
        $this->changePermissions($id, GrantChange::Replace, $permissions);
    }

    private function changePermissions(int $id, GrantChange $change, array $permissions): void
    {
        $this->gate->authorize(AccessPermissions::ROLE_MANAGE_PERMISSIONS);
        $this->journal->run(
            (new Role)->getConnection(),
            fn (): ChangePlan => $this->grants->plan($this->roles->find($id, lock: true), 'role', $change, $permissions),
        );
    }

    private function assertAvailable(string $name): void
    {
        if ($this->roles->query()->where('name', $name)->exists()) {
            throw new InvalidArgumentException('access-control::access.role_conflict');
        }
    }
}
