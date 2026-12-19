<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl;

use Composer\InstalledVersions;

/** @internal */
final class InstalledPackages
{
    /** @return array<string, true> */
    public function names(): array
    {
        $names = [];
        foreach (InstalledVersions::getAllRawData() as $inventory) {
            $root = $inventory['root'];
            $names[$root['name']] = true;
            foreach ($inventory['versions'] as $name => $package) {
                $path = $package['install_path'] ?? null;
                if (is_string($path) && is_dir($path)) {
                    $names[$name] = true;
                }
            }
        }

        return $names;
    }
}
