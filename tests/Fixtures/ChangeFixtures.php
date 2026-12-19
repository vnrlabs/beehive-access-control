<?php

declare(strict_types=1);

use Illuminate\Database\Connection;
use Illuminate\Foundation\Application;
use VnrLabs\Beehive\PlatformContracts\AuditEntry;
use VnrLabs\Beehive\PlatformContracts\AuditRecorder;
use VnrLabs\Beehive\PlatformHookContracts\HookArguments;
use VnrLabs\Beehive\PlatformHookContracts\HookContext;
use VnrLabs\Beehive\PlatformHookContracts\HookDispatcher;

final class AuditFixture implements AuditRecorder
{
    public bool $fail = false;

    public ?Closure $observe = null;

    public function __construct(private readonly Connection $db) {}

    public static function bind(Application $app): self
    {
        $db = $app['db']->connection();
        $db->getSchemaBuilder()->create('fixture_audit', static function ($table): void {
            $table->id();
            $table->string('action');
            $table->text('entry');
        });
        $recorder = new self($db);
        $app->instance(AuditRecorder::class, $recorder);

        return $recorder;
    }

    public function record(AuditEntry $entry): void
    {
        $this->observe?->__invoke($entry);
        $this->db->table('fixture_audit')->insert(['action' => $entry->action, 'entry' => json_encode($entry, JSON_THROW_ON_ERROR)]);
        if ($this->fail) {
            throw new RuntimeException('fixture audit failure');
        }
    }
}

final class AccessHookFixture implements HookDispatcher
{
    public array $actions = [];

    public ?Closure $observe = null;

    public function doAction(string $name, ?HookArguments $arguments = null, ?HookContext $context = null): void
    {
        $this->actions[] = [$name, $arguments?->all(), $context];
        $this->observe?->__invoke($name);
    }

    public function applyFilters(string $name, mixed $value, ?HookArguments $arguments = null, ?HookContext $context = null): mixed
    {
        return $value;
    }
}
