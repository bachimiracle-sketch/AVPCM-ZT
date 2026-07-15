"""Phase 3: Add tenant isolation and multi-tenancy support.

Implements Row-Level Security (RLS) for complete data isolation.

Revision ID: 002
Revises: 001
Create Date: 2026-05-29
"""

from alembic import op
import sqlalchemy as sa

revision = '002'
down_revision = '001'
branch_labels = None
depends_on = None


def upgrade():
    """Add tenant support and enable RLS."""
    
    # ── Create Tenants Table ──────────────────────────────────────────────
    op.create_table(
        'tenants',
        sa.Column('tenant_id', sa.Text(), nullable=False),
        sa.Column('name', sa.Text(), nullable=False),
        sa.Column('description', sa.Text()),
        sa.Column('region', sa.Text(), server_default='NG'),
        sa.Column('subscription_tier', sa.Text(), server_default='STANDARD'),
        sa.Column('max_devices', sa.Integer(), server_default='-1'),
        sa.Column('max_users', sa.Integer(), server_default='-1'),
        sa.Column('status', sa.Text(), server_default='ACTIVE'),
        sa.Column('created_at', sa.DateTime(), server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(), server_default=sa.func.now(), onupdate=sa.func.now()),
        sa.PrimaryKeyConstraint('tenant_id')
    )
    op.create_index('idx_tenants_status', 'tenants', ['status'])
    op.create_index('idx_tenants_region', 'tenants', ['region'])
    
    # ── Create Tenant Settings Table ─────────────────────────────────────
    op.create_table(
        'tenant_settings',
        sa.Column('setting_id', sa.Text(), nullable=False),
        sa.Column('tenant_id', sa.Text(), nullable=False),
        sa.Column('setting_key', sa.Text(), nullable=False),
        sa.Column('setting_value', sa.Text()),
        sa.Column('created_at', sa.DateTime(), server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(), server_default=sa.func.now(), onupdate=sa.func.now()),
        sa.PrimaryKeyConstraint('setting_id'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.tenant_id']),
        sa.UniqueConstraint('tenant_id', 'setting_key', name='uq_tenant_setting')
    )
    op.create_index('idx_tenant_settings_tenant', 'tenant_settings', ['tenant_id'])
    
    # ── Add Tenant Columns to Existing Tables ────────────────────────────
    
    # device_groups
    op.add_column('device_groups', sa.Column('tenant_id', sa.Text(), nullable=True))
    op.create_foreign_key('fk_device_groups_tenant', 'device_groups', 'tenants', 
                          ['tenant_id'], ['tenant_id'])
    op.create_index('idx_device_groups_tenant', 'device_groups', ['tenant_id'])
    
    # users
    op.add_column('users', sa.Column('tenant_id', sa.Text(), nullable=True))
    op.create_foreign_key('fk_users_tenant', 'users', 'tenants', 
                          ['tenant_id'], ['tenant_id'])
    op.create_index('idx_users_tenant', 'users', ['tenant_id'])
    op.create_unique_constraint('uq_users_tenant_username', 'users', 
                                ['tenant_id', 'username'])
    
    # admin_sessions
    op.add_column('admin_sessions', sa.Column('tenant_id', sa.Text(), nullable=True))
    op.create_foreign_key('fk_admin_sessions_tenant', 'admin_sessions', 'tenants',
                          ['tenant_id'], ['tenant_id'])
    op.create_index('idx_admin_sessions_tenant', 'admin_sessions', ['tenant_id'])
    
    # revoked_tokens
    op.add_column('revoked_tokens', sa.Column('tenant_id', sa.Text(), nullable=True))
    op.create_foreign_key('fk_revoked_tokens_tenant', 'revoked_tokens', 'tenants',
                          ['tenant_id'], ['tenant_id'])
    op.create_index('idx_revoked_tokens_tenant', 'revoked_tokens', ['tenant_id'])
    
    # devices
    op.add_column('devices', sa.Column('tenant_id', sa.Text(), nullable=True))
    op.create_foreign_key('fk_devices_tenant', 'devices', 'tenants',
                          ['tenant_id'], ['tenant_id'])
    op.create_index('idx_devices_tenant', 'devices', ['tenant_id'])
    
    # device_tokens
    op.add_column('device_tokens', sa.Column('tenant_id', sa.Text(), nullable=True))
    op.create_foreign_key('fk_device_tokens_tenant', 'device_tokens', 'tenants',
                          ['tenant_id'], ['tenant_id'])
    op.create_index('idx_device_tokens_tenant', 'device_tokens', ['tenant_id'])
    
    # enrollment_keys
    op.add_column('enrollment_keys', sa.Column('tenant_id', sa.Text(), nullable=True))
    op.create_foreign_key('fk_enrollment_keys_tenant', 'enrollment_keys', 'tenants',
                          ['tenant_id'], ['tenant_id'])
    op.create_index('idx_enrollment_keys_tenant', 'enrollment_keys', ['tenant_id'])
    
    # jobs
    op.add_column('jobs', sa.Column('tenant_id', sa.Text(), nullable=True))
    op.create_foreign_key('fk_jobs_tenant', 'jobs', 'tenants',
                          ['tenant_id'], ['tenant_id'])
    op.create_index('idx_jobs_tenant', 'jobs', ['tenant_id'])
    
    # scans
    op.add_column('scans', sa.Column('tenant_id', sa.Text(), nullable=True))
    op.create_foreign_key('fk_scans_tenant', 'scans', 'tenants',
                          ['tenant_id'], ['tenant_id'])
    op.create_index('idx_scans_tenant', 'scans', ['tenant_id'])
    
    # findings
    op.add_column('findings', sa.Column('tenant_id', sa.Text(), nullable=True))
    op.create_foreign_key('fk_findings_tenant', 'findings', 'tenants',
                          ['tenant_id'], ['tenant_id'])
    op.create_index('idx_findings_tenant', 'findings', ['tenant_id'])
    
    # audit_logs
    op.add_column('audit_logs', sa.Column('tenant_id', sa.Text(), nullable=True))
    op.create_foreign_key('fk_audit_logs_tenant', 'audit_logs', 'tenants',
                          ['tenant_id'], ['tenant_id'])
    op.create_index('idx_audit_logs_tenant', 'audit_logs', ['tenant_id'])
    
    # ── Create Row-Level Security (RLS) Policies ──────────────────────────
    
    # Enable RLS on all tenant-aware tables
    for table_name in ['device_groups', 'users', 'admin_sessions', 'revoked_tokens',
                       'devices', 'device_tokens', 'enrollment_keys', 'jobs', 'scans',
                       'findings', 'audit_logs', 'tenant_settings']:
        op.execute(f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY;")
    
    # Create tenant isolation policy for each table
    for table_name in ['device_groups', 'users', 'admin_sessions', 'revoked_tokens',
                       'devices', 'device_tokens', 'enrollment_keys', 'jobs', 'scans',
                       'findings', 'audit_logs', 'tenant_settings']:
        policy_name = f"tenant_isolation_{table_name}"
        op.execute(f"""
            CREATE POLICY {policy_name} ON {table_name}
            USING (tenant_id = current_setting('app.tenant_id')::text)
            WITH CHECK (tenant_id = current_setting('app.tenant_id')::text);
        """)
    
    # ── Create Service Account Role ───────────────────────────────────────
    # NOTE: This requires superuser privileges and must be created manually:
    # As postgres superuser, run:
    #   CREATE ROLE avpcm_service WITH LOGIN;
    #   ALTER ROLE avpcm_service BYPASSRLS;
    #   GRANT CONNECT ON DATABASE avpcm_zt TO avpcm_service;
    #   GRANT USAGE ON SCHEMA public TO avpcm_service;
    #   GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO avpcm_service;
    #   GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO avpcm_service;
    
    # Skip role creation - must be done manually by superuser
    print("[alembic] Note: avpcm_service role must be created manually by postgres superuser.")
    
    print("[alembic] Tenant isolation support added successfully")


def downgrade():
    """Remove tenant support and RLS."""
    
    # Drop policies
    for table_name in ['device_groups', 'users', 'admin_sessions', 'revoked_tokens',
                       'devices', 'device_tokens', 'enrollment_keys', 'jobs', 'scans',
                       'findings', 'audit_logs', 'tenant_settings']:
        op.execute(f"DROP POLICY tenant_isolation_{table_name} ON {table_name};")
        op.execute(f"ALTER TABLE {table_name} DISABLE ROW LEVEL SECURITY;")
    
    # NOTE: avpcm_service role must be dropped manually by superuser if needed
    
    # Drop tenant_id columns
    for table_name in ['device_groups', 'users', 'admin_sessions', 'revoked_tokens',
                       'devices', 'device_tokens', 'enrollment_keys', 'jobs', 'scans',
                       'findings', 'audit_logs']:
        op.drop_index(f'idx_{table_name}_tenant', table_name=table_name)
        op.drop_constraint(f'fk_{table_name}_tenant', table_name, type_='foreignkey')
        op.drop_column(table_name, 'tenant_id')
    
    # Drop tenant settings table
    op.drop_index('idx_tenant_settings_tenant', 'tenant_settings')
    op.drop_table('tenant_settings')
    
    # Drop tenants table
    op.drop_index('idx_tenants_status', 'tenants')
    op.drop_index('idx_tenants_region', 'tenants')
    op.drop_table('tenants')
