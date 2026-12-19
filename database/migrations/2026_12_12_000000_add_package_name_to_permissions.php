<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table(config('permission.table_names.permissions'), static function (Blueprint $table): void {
            $table->string('package_name')->nullable();
            $table->index('package_name', 'beehive_permission_package_name_index');
        });
    }

    public function down(): void
    {
        Schema::table(config('permission.table_names.permissions'), static function (Blueprint $table): void {
            $table->dropIndex('beehive_permission_package_name_index');
            $table->dropColumn('package_name');
        });
    }
};
