<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl;

use VnrLabs\Beehive\PlatformContracts\PermissionDefinition;

final readonly class PermissionStatus
{
    /**
     * @param  'active'|'unsynchronized'|'obsolete'  $status
     * @param  'installed'|'absent'|'unknown'  $installation
     */
    public function __construct(
        public string $key,
        public ?PermissionDefinition $definition,
        public ?string $packageName,
        public string $status,
        public string $installation,
    ) {}

    public function assignable(): bool
    {
        return $this->status === 'active';
    }
}
