<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Collection;
use InvalidArgumentException;
use Spatie\Permission\Models\Permission;
use VnrLabs\Beehive\AccessControl\Changes\ChangePlan;
use VnrLabs\Beehive\AccessControl\Changes\ChangeResult;
use VnrLabs\Beehive\PlatformContracts\PermissionCatalog;

/** @internal */
final readonly class PermissionGrants
{
    public function __construct(private PermissionEnvironment $environment, private PermissionCatalog $catalog) {}

    /** @return Builder<Permission> */
    public function query(): Builder
    {
        return Permission::query()->where('guard_name', $this->environment->guard());
    }

    /** @return list<string> */
    public function direct(Model $subject): array
    {
        return $subject->permissions()->where('guard_name', $this->environment->guard())->pluck('name')->sort(SORT_STRING)->values()->all();
    }

    public function plan(Model $subject, string $subjectType, GrantChange $change, array $requested): ChangePlan
    {
        $id = (string) $subject->getKey();
        $before = $this->direct($subject);
        $requested = $this->resolve($requested)->pluck('name')->all();
        $after = $change->apply($before, $requested, SORT_STRING);
        $added = array_diff($after, $before);
        if ($added !== [] && array_diff_key(array_flip($added), $this->catalog->discover()) !== []) {
            throw new InvalidArgumentException('access-control::access.permission_obsolete');
        }

        return new ChangePlan('access-control.'.$subjectType.'.permissions.'.$change->value, $subjectType.'.permissions-changed', $subjectType, $id, ['permissions' => $before], ['permissions' => $after], function () use ($subject, $id, $before, $after, $added): ChangeResult {
            foreach ($this->resolve(array_diff($before, $after)) as $removed) {
                $subject->revokePermissionTo($removed);
            }
            if ($added !== []) {
                $subject->givePermissionTo($this->resolve($added));
            }

            return new ChangeResult($id, ['permissions' => $this->direct($subject)]);
        });
    }

    /** @return Collection<int, Permission> */
    private function resolve(array $names): Collection
    {
        foreach ($names as $name) {
            if (! is_string($name) || $name === '') {
                throw new InvalidArgumentException('access-control::access.permission_not_found');
            }
        }

        $names = array_values(array_unique($names));
        $permissions = $this->query()->whereIn('name', $names)->lockForUpdate()->get();
        if (array_diff($names, $permissions->pluck('name')->all()) !== []) {
            throw new InvalidArgumentException('access-control::access.permission_not_found');
        }

        return $permissions;
    }
}
