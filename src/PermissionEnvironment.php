<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl;

use Illuminate\Contracts\Config\Repository;
use LogicException;

/** @internal */
final readonly class PermissionEnvironment
{
    public function __construct(private Repository $config) {}

    public function guard(): string
    {
        $guard = $this->config->get('access-control.guard');
        if (! is_string($guard) || $guard === '' || ! is_array($this->config->get('auth.guards.'.$guard))
            || $this->config->get('permission.teams') || $this->config->get('permission.enable_wildcard_permission')) {
            throw new LogicException('access-control::access.invalid_configuration');
        }

        return $guard;
    }
}
