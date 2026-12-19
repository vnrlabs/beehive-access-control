<?php

declare(strict_types=1);

return [
    'bootstrap_complete' => 'Administrator access is configured for the supplied account.',
    'permission_obsolete' => 'An obsolete permission cannot be newly granted directly.',
    'permission_active' => 'An active permission cannot be removed.',
    'permission_not_found' => 'The permission does not exist for the configured guard.',
    'invalid_configuration' => 'Review the Access Control configuration.',
    'role_not_found' => 'The role does not exist in the configured permission guard.',
    'invalid_role_name' => 'Enter a valid role name.',
    'role_conflict' => 'A role with that name already exists in the configured permission guard.',
    'invalid_target' => 'Supply an existing compatible account on the permission connection.',
    'target_guard' => 'The account does not use the configured permission guard.',
    'audit_required' => 'Configure a compatible audit recorder before changing access.',
    'actor_required' => 'An authenticated actor is required for an administrative change.',
    'change_not_persisted' => 'The requested access change was not persisted.',
    'invalid_contributor' => 'A tagged class must implement PermissionContributor.',
    'invalid_definition' => 'Use a valid package, resource, and operation key with a translation key.',
    'duplicate_definition' => 'Permission definition keys must be unique.',
    'sync_complete' => 'Permission synchronization completed. Created: :count.',
    'obsolete_retained' => 'Obsolete permission retained: :key',
];
