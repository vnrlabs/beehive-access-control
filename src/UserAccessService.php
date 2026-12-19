<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl;

use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use InvalidArgumentException;
use Spatie\Permission\Models\Role;
use VnrLabs\Beehive\AccessControl\Changes\ChangeJournal;
use VnrLabs\Beehive\AccessControl\Changes\ChangePlan;
use VnrLabs\Beehive\AccessControl\Changes\ChangeResult;

final readonly class UserAccessService
{
    public function __construct(
        private Gate $gate,
        private AuthFactory $auth,
        private AccountTarget $targets,
        private PermissionEnvironment $environment,
        private RoleStore $roleStore,
        private ChangeJournal $journal,
        private PermissionGrants $grants,
    ) {}

    /** @return list<RoleData> */
    public function roles(Authenticatable $target): array
    {
        $account = $this->readableAccount($target);

        return $account->roles()->where('guard_name', $this->environment->guard())->orderBy('name')->get()
            ->map(static fn (Role $role): RoleData => RoleData::fromRole($role))->all();
    }

    /** @param list<int> $roleIds */
    public function assignRoles(Authenticatable $target, array $roleIds): void
    {
        $this->changeRoles($target, GrantChange::Assign, $roleIds);
    }

    /** @param list<int> $roleIds */
    public function removeRoles(Authenticatable $target, array $roleIds): void
    {
        $this->changeRoles($target, GrantChange::Remove, $roleIds);
    }

    /** @param list<int> $roleIds */
    public function replaceRoles(Authenticatable $target, array $roleIds): void
    {
        $this->changeRoles($target, GrantChange::Replace, $roleIds);
    }

    /** @return list<string> */
    public function directPermissions(Authenticatable $target): array
    {
        return $this->grants->direct($this->readableAccount($target));
    }

    /** @return list<string> */
    public function effectivePermissions(Authenticatable $target): array
    {
        $account = $this->loadGrantSources($target);
        $keys = $account->permissions->pluck('name');
        foreach ($account->roles as $role) {
            $keys->push(...$role->permissions->pluck('name')->all());
        }

        return $keys->unique()->sort(SORT_STRING)->values()->all();
    }

    /** @return list<EffectivePermissionGrant> */
    public function effectivePermissionGrants(Authenticatable $target): array
    {
        $account = $this->loadGrantSources($target);
        $direct = $account->permissions->keyBy('name');
        $sources = [];
        foreach ($account->roles as $role) {
            $data = RoleData::fromRole($role);
            foreach ($role->permissions as $permission) {
                $sources[$permission->name][] = $data;
            }
        }

        $keys = array_keys($direct->all() + $sources);
        sort($keys, SORT_STRING);

        return array_map(
            static fn (string $key): EffectivePermissionGrant => new EffectivePermissionGrant($key, $direct->has($key), $sources[$key] ?? []),
            $keys,
        );
    }

    private function loadGrantSources(Authenticatable $target): Model&Authenticatable
    {
        $account = $this->readableAccount($target);
        $guard = $this->environment->guard();
        $permissions = static fn (BelongsToMany $relation) => $relation->where('guard_name', $guard);

        return $account->load([
            'permissions' => $permissions,
            'roles' => static fn (BelongsToMany $relation) => $relation->where('guard_name', $guard)->orderBy('name')->orderBy($relation->getRelated()->getQualifiedKeyName()),
            'roles.permissions' => $permissions,
        ]);
    }

    /** @param list<string> $permissions */
    public function assignPermissions(Authenticatable $target, array $permissions): void
    {
        $this->changePermissions($target, GrantChange::Assign, $permissions);
    }

    /** @param list<string> $permissions */
    public function removePermissions(Authenticatable $target, array $permissions): void
    {
        $this->changePermissions($target, GrantChange::Remove, $permissions);
    }

    /** @param list<string> $permissions */
    public function replacePermissions(Authenticatable $target, array $permissions): void
    {
        $this->changePermissions($target, GrantChange::Replace, $permissions);
    }

    private function changePermissions(Authenticatable $target, GrantChange $change, array $permissions): void
    {
        $this->gate->authorize(AccessPermissions::USER_MANAGE_PERMISSIONS);
        $this->changeAccount($target, fn (Model $account): ChangePlan => $this->grants->plan($account, 'user', $change, $permissions), 'permissions', UserAccessTargetPolicy::MANAGE_PERMISSIONS);
    }

    private function changeRoles(Authenticatable $target, GrantChange $change, array $roleIds): void
    {
        $this->gate->authorize(AccessPermissions::USER_MANAGE_ROLES);
        $this->changeAccount($target, function (Model $account) use ($change, $roleIds): ChangePlan {
            foreach ($roleIds as $id) {
                if (! is_int($id) || $id < 1) {
                    throw new InvalidArgumentException('access-control::access.role_not_found');
                }
            }
            $roleIds = array_values(array_unique($roleIds));
            $before = $this->roleIds($account);
            $roles = $this->roleStore->query()->whereKey(array_unique([...$roleIds, ...$before]))
                ->orderBy('id')->lockForUpdate()->get()->keyBy('id');
            if (array_diff($roleIds, $roles->keys()->all()) !== []) {
                throw new InvalidArgumentException('access-control::access.role_not_found');
            }
            $after = $change->apply($before, $roleIds, SORT_NUMERIC);
            $id = (string) $account->getKey();

            return new ChangePlan('access-control.user.roles.'.$change->value, 'user.roles-changed', 'user', $id, ['roles' => $before], ['roles' => $after], function () use ($account, $id, $before, $after, $roles): ChangeResult {
                foreach (array_diff($before, $after) as $removed) {
                    $account->removeRole($roles[$removed]);
                }
                $added = array_diff($after, $before);
                if ($added !== []) {
                    $account->assignRole($roles->only($added)->values());
                }

                return new ChangeResult($id, ['roles' => $this->roleIds($account)]);
            });
        }, 'roles', UserAccessTargetPolicy::MANAGE_ROLES);
    }

    private function readableAccount(Authenticatable $target): Model&Authenticatable
    {
        $this->gate->authorize(AccessPermissions::USER_READ);
        $account = $this->targets->fresh($target);
        $this->gate->authorize(UserAccessTargetPolicy::READ, $account);

        return $account;
    }

    /** @return list<int> */
    private function roleIds(Model $account): array
    {
        return $account->roles()->where('guard_name', $this->environment->guard())->orderBy('id')->pluck('id')->map(static fn ($id): int => (int) $id)->all();
    }

    /** @param \Closure(Model): ChangePlan $prepare */
    private function changeAccount(Authenticatable $target, \Closure $prepare, string $relation, string $ability): void
    {
        $account = null;
        try {
            $this->journal->run((new Role)->getConnection(), function () use ($target, $prepare, $ability, &$account): ChangePlan {
                $account = $this->targets->fresh($target, lock: true);

                $this->gate->authorize($ability, $account);

                return $prepare($account);
            });
        } finally {
            if ($account !== null) {
                $target->unsetRelation($relation);
                $actor = $this->auth->guard()->user();
                if ($actor instanceof Model && $actor->is($account)) {
                    $actor->unsetRelation($relation);
                }
            }
        }
    }
}
