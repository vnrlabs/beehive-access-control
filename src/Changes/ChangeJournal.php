<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl\Changes;

use Closure;
use DateTimeImmutable;
use DateTimeZone;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Container\Container;
use Illuminate\Database\Connection;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Str;
use LogicException;
use Spatie\Permission\PermissionRegistrar;
use VnrLabs\Beehive\PlatformContracts\ActorReference;
use VnrLabs\Beehive\PlatformContracts\AuditContext;
use VnrLabs\Beehive\PlatformContracts\AuditEntryFactory;
use VnrLabs\Beehive\PlatformContracts\AuditRecorder;
use VnrLabs\Beehive\PlatformContracts\FieldChange;
use VnrLabs\Beehive\PlatformContracts\FieldChangeCollection;
use VnrLabs\Beehive\PlatformContracts\FieldValue;
use VnrLabs\Beehive\PlatformContracts\PrincipalContext;
use VnrLabs\Beehive\PlatformContracts\RequestContext;
use VnrLabs\Beehive\PlatformHookContracts\HookArguments;
use VnrLabs\Beehive\PlatformHookContracts\HookContext;
use VnrLabs\Beehive\PlatformHookContracts\HookDispatcher;

/** @internal Only authorized service operations and trusted bootstrap may call this. */
final readonly class ChangeJournal
{
    public function __construct(
        private Container $container,
        private AuthFactory $auth,
        private PermissionRegistrar $registrar,
        private AuditEntryFactory $audit,
    ) {}

    /** @param Closure(): ?ChangePlan $prepare */
    public function run(Connection $connection, Closure $prepare, ?ActorReference $trustedCli = null): mixed
    {
        return $connection->transaction(function () use ($connection, $prepare, $trustedCli): mixed {
            $plan = $prepare();
            if ($plan === null || $plan->before === $plan->proposed) {
                return null;
            }
            if (! $this->container->bound(AuditRecorder::class)) {
                throw new LogicException('access-control::access.audit_required');
            }
            $hooks = $this->container->bound(HookDispatcher::class) ? $this->container->make(HookDispatcher::class) : null;
            $request = $this->container->bound(RequestContext::class) ? $this->container->make(RequestContext::class) : null;
            $context = new HookContext(
                (string) Str::uuid(), new DateTimeImmutable('now', new DateTimeZone('UTC')),
                $request?->requestId(), $request?->correlationId(), $trustedCli ?? $this->actor(),
            );

            $hooks?->doAction('access-control.change.before', $this->arguments($plan, $plan->subjectId, $plan->proposed), $context);
            $actorModel = $trustedCli === null ? $this->auth->guard()->user() : null;
            $forget = function () use ($actorModel): void {
                $this->registrar->forgetCachedPermissions();
                if ($actorModel instanceof Model) {
                    $actorModel->unsetRelation('roles')->unsetRelation('permissions');
                }
            };
            $connection->afterRollBack($forget);
            $result = ($plan->write)();
            $changes = $this->changes($plan->before, $result->snapshot);
            if (count($changes) === 0) {
                throw new LogicException('access-control::access.change_not_persisted');
            }
            $auditContext = new AuditContext(
                occurredAt: $context->occurredAt,
                actor: $context->actor,
                requestId: $context->requestId,
                correlationId: $context->correlationId,
                operationId: $context->operationId,
            );
            $this->audit->create($plan->auditAction, $plan->subjectType, $result->subjectId, $auditContext)
                ->withChanges($changes)
                ->record();

            $arguments = $hooks === null ? null : $this->arguments($plan, $result->subjectId, $result->snapshot);
            $connection->afterCommit(function () use ($forget, $hooks, $arguments, $context): void {
                $forget();
                $hooks?->doAction('access-control.change.after', $arguments, $context);
            });

            return $result->value;
        });
    }

    private function actor(): ActorReference
    {
        if ($this->container->bound(PrincipalContext::class)) {
            $actor = $this->container->make(PrincipalContext::class)->principal()?->actor;
            if ($actor !== null) {
                return $actor;
            }
        }
        $id = $this->auth->guard()->user()?->getAuthIdentifier();
        if ((! is_string($id) && ! is_int($id)) || (string) $id === '') {
            throw new LogicException('access-control::access.actor_required');
        }

        return new ActorReference('user', (string) $id);
    }

    private function arguments(ChangePlan $plan, ?string $subjectId, array $state): HookArguments
    {
        return new HookArguments([
            'operation' => $plan->operation,
            'subjectType' => $plan->subjectType,
            'subjectId' => $subjectId,
            'old' => $plan->before,
            'new' => $state,
        ]);
    }

    private function changes(array $before, array $after): FieldChangeCollection
    {
        $fields = [];
        foreach (array_unique([...array_keys($before), ...array_keys($after)]) as $key) {
            $old = array_key_exists($key, $before) ? FieldValue::present($before[$key]) : FieldValue::absent();
            $new = array_key_exists($key, $after) ? FieldValue::present($after[$key]) : FieldValue::absent();
            if ($old->present !== $new->present || $old->value !== $new->value) {
                $fields[] = new FieldChange($key, $old, $new);
            }
        }

        return new FieldChangeCollection($fields);
    }
}
