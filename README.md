# Beehive Access Control

Install `vnrlabs/access-control` in a Laravel 13 host on PHP 8.5. The package uses Spatie Laravel Permission 8.6.1 or a compatible 8.x release, the Laravel container and Gate, and neutral Beehive contracts. The host supplies its account model and any required audit recorder.

Install the package from your configured Composer repository:

```sh
composer require vnrlabs/access-control
```

From this directory, run `composer validate --strict --no-check-lock` and `composer --working-dir=tests/ci test`. The test command installs the package into an isolated Laravel host. Composer discovery loads configuration and translations without writing permission data.

Publish Spatie's native configuration and migration:

```sh
php artisan vendor:publish --provider='Spatie\Permission\PermissionServiceProvider' --tag=permission-config
php artisan vendor:publish --provider='Spatie\Permission\PermissionServiceProvider' --tag=permission-migrations
```

Run `php artisan migrate` after reviewing the native schema and morph-key columns. The five native tables use `permission.table_names`. The two assignment morph-key columns must match the host account key type. Use the native integer columns for integer IDs, or change both to UUID columns for UUID accounts. Role and permission IDs remain numeric. After the native permission tables exist, publish the Access Control migration with `php artisan vendor:publish --tag=access-control-migrations` and run `php artisan migrate` again. This adds nullable, indexed `package_name` to the configured permission table on fresh installs and upgrades.

Set `access-control.guard` to the common permission namespace. Implement the same namespace on the host's Eloquent authentication model using Spatie's `HasRoles` and `guardName()`. Session and bearer authentication can use different Laravel guards with that same model. Keep Spatie teams and wildcard permissions disabled.

Contribute permissions with the neutral `PermissionContributor` contract and Laravel's `beehive.permissions` tag. Use lowercase `package.resource.operation` keys; each word may be hyphenated. Supply a translation key and optional group key. `PermissionService` exposes Gate-protected catalogue reads with publisher and audit-read metadata where present. Access Control binds the shared Platform Contracts catalogue to current Laravel tags when the host has no binding. A host-provided catalogue, including one supplied by Foundation, takes precedence. Catalogue validation errors use the `platform-contracts` translation namespace. Access Control publishes one explicit audit-read definition, `access-control.audit.read`. It carries the same Composer package identity as Access Control audit events. Sync registers the permission, and the normal grant services can assign it explicitly.

Run `php artisan platform:permissions:sync` after migrations and before serving a deployment. Treat failure as a deployment failure. The command validates the entire catalogue before writing, inserts missing permissions for the common guard and reports obsolete names. Trusted package ownership is persisted by this command and retained if the contributor disappears. Existing IDs and grants remain until an administrator explicitly removes them.

A consuming service authorizes its operation key with native Laravel Gate and separately authorizes its resource ability on the resolved model. Apply independent tenant or visibility filters in the query before lookup, listing or counting. A host can replace a resource policy through Laravel's policy registration. Such a replacement does not change the operation grant or widen the query. Reserve resource policy names from the Spatie grant catalogue.

Bind a real `AuditRecorder` before administering access. Use a recorder that writes through the same database connection and transaction as Spatie. The shared audit factory binds the publisher as `vnrlabs/access-control` from its Composer manifest. Audits carry past-tense event keys such as `role.created` and `user.roles-changed`. The hooks retain their operation keys and carry the subject type and ID and safe old/new fields. Audit and hooks share the operation ID and trusted attribution. The before action runs before persistence. The after action runs after the outer transaction commits, so an after-action exception can surface after the change is committed. Failed audit recording rolls the mutation back. No-op operations emit no mutation hooks or audit.

For account grant operations, resolve an existing account through the host and pass the persisted model to `UserAccessService`. The service authorizes the acting user separately, reloads the target and uses fresh native associations. The account and native role/permission storage must share the configured permission connection.

## Bootstrap initial administrator access

After migrations, configure the provider on the Laravel guard named by `access-control.guard` and bind a compatible audit recorder. Resolve the account ID from the host's existing account records. A trusted operator runs:

```sh
php artisan platform:access:bootstrap --user-id=42
```

The command synchronizes contributed definitions and gives the existing account the configured administrator role (`access-control.administrator_role`, default `administrator`). It adds the ten Access Control management grants and the package’s `access-control.audit.read` grant, preserves existing grants and records each actual change with CLI attribution. An unchanged repeat has no additional audit entries. Use `platform:permissions:sync` for normal deployments and invoke bootstrap manually when needed.


## Service and host composition

Resolve `RoleService`, `PermissionService` and `UserAccessService` through Laravel's container. Their operation-specific abilities are defined in `AccessPermissions`. Use `RoleService` for the role lifecycle and role grants, `PermissionService` for catalogue and obsolete permissions, and `UserAccessService` for assignments and direct/effective grants on host-supplied accounts. Binding localized package messages to an HTTP or UI response is the consuming adapter's responsibility.

The clean Laravel tests use native Spatie tables and an audit fixture sharing the same database connection. They cover standalone installation, deployment sync, bootstrap, management services, transaction failures and independent resource policy checks. An optional host can bind a real `AuditRecorder` and `HookDispatcher`. BRD-14 owns verification of the actual audit database and hook runtime in the distributed host, including audit rollback and outer-commit hook delivery.

`PermissionService::catalogue()` requires `access-control.permission.read` and returns current definitions alongside common-guard history. Rows distinguish active, unsynchronized and obsolete permissions. Only active rows are assignable. Installation status uses Composer's root and physical package paths. Historical rows retain their saved owner and use the ability key as display fallback. Active labels and audit markers come from the current definition.

Role and user direct-grant operations require a synchronized current definition for each new permission. A replacement can retain an existing obsolete direct grant and authorized removals can revoke it. Assigning a role still inherits its retained obsolete permissions.

Supplied-user reads and grant changes also authorize the freshly resolved account. The package registers `readUserAccessGrants`, `manageUserAccessRoles`, and `manageUserAccessPermissions` as native resource abilities. The default allows an authenticated operator with the corresponding operation grant to act on a compatible account visible through its model scopes. Register a policy for the host account model with `Gate::policy()` and define these methods to add tenant or account restrictions. Reserve these ability names for policies. Model scopes still constrain resolution, and writes authorize the fresh target inside the transaction.

`UserAccessService::effectivePermissionGrants($target)` returns one immutable row per effective key, with a direct flag and all contributing roles. It includes retained obsolete grants and uses the configured common guard. It requires the same operation grant and target policy as `effectivePermissions($target)`, which returns only keys. Join with the independently protected catalogue when presenting labels or ownership.

## Standalone CI

Run `composer --working-dir=tests/ci test` with PHP 8.5, Git and Composer. The test fixture fetches the pinned standalone dependencies into a temporary directory. Development aliases exist only in the clean consumer fixture. See [migration provenance](MIGRATION_PROVENANCE.md) for the original source revision.
