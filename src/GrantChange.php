<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl;

/** @internal */
enum GrantChange: string
{
    case Assign = 'assign';
    case Remove = 'remove';
    case Replace = 'replace';

    /** @template T of int|string
     * @param  list<T>  $current
     * @param  list<T>  $requested
     * @return list<T>
     */
    public function apply(array $current, array $requested, int $sort): array
    {
        $result = match ($this) {
            self::Assign => array_unique([...$current, ...$requested]),
            self::Remove => array_diff($current, $requested),
            self::Replace => $requested,
        };
        sort($result, $sort);

        return $result;
    }
}
