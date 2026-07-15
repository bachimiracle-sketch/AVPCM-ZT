"""Alembic migration: Phase 4B/4D - Compliance & Monitoring Infrastructure

Revision ID: 003
Revises: 002
Create Date: 2026-05-29 17:00:00.000000

Adds:
- Enhanced audit_logs table with request/response bodies and field changes
- data_retention_policies table
- request_logs table (for performance monitoring)
- query_logs table (for database performance monitoring)
"""

from alembic import op
import sqlalchemy as sa


revision = '003'
down_revision = '002'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ── Enhanced Audit Logs ─────────────────────────────────────────────────
    # Add new columns to audit_logs for Phase 4B compliance
    op.add_column('audit_logs', sa.Column('actor_id', sa.String(36), nullable=True))
    op.add_column('audit_logs', sa.Column('actor_role', sa.String(50), nullable=True))
    op.add_column('audit_logs', sa.Column('resource_type', sa.String(100), nullable=True))
    op.add_column('audit_logs', sa.Column('resource_id', sa.String(36), nullable=True))
    op.add_column('audit_logs', sa.Column('request_body', sa.Text(), nullable=True))
    op.add_column('audit_logs', sa.Column('response_body', sa.Text(), nullable=True))
    op.add_column('audit_logs', sa.Column('field_changes', sa.Text(), nullable=True))
    op.add_column('audit_logs', sa.Column('error', sa.Text(), nullable=True))
    op.add_column('audit_logs', sa.Column('status', sa.String(20), nullable=True, server_default='SUCCESS'))
    
    # Add indexes for common queries
    op.create_index('ix_audit_logs_tenant_action', 'audit_logs', ['tenant_id', 'action'])
    op.create_index('ix_audit_logs_tenant_timestamp', 'audit_logs', ['tenant_id', 'created_at'])
    op.create_index('ix_audit_logs_actor', 'audit_logs', ['actor_id', 'created_at'])
    
    # ── Data Retention Policies (Phase 4B) ───────────────────────────────────
    op.create_table(
        'data_retention_policies',
        sa.Column('policy_id', sa.String(36), nullable=False),
        sa.Column('tenant_id', sa.String(36), nullable=False),
        sa.Column('retention_days', sa.Integer(), nullable=False, default=90),
        sa.Column('resource_types', sa.Text(), nullable=True),  # JSON array
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('policy_id'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.tenant_id']),
    )
    op.create_index('ix_retention_policies_tenant', 'data_retention_policies', ['tenant_id'])
    
    # ── Request Logs (Phase 4D - Performance Monitoring) ─────────────────────
    op.create_table(
        'request_logs',
        sa.Column('log_id', sa.String(36), nullable=False),
        sa.Column('tenant_id', sa.String(36), nullable=False),
        sa.Column('method', sa.String(10), nullable=False),
        sa.Column('path', sa.String(500), nullable=False),
        sa.Column('status_code', sa.Integer(), nullable=False),
        sa.Column('duration_ms', sa.Float(), nullable=False),
        sa.Column('ip_address', sa.String(45), nullable=True),
        sa.Column('user_agent', sa.String(500), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint('log_id'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.tenant_id']),
    )
    op.create_index('ix_request_logs_tenant_created', 'request_logs', ['tenant_id', 'created_at'])
    op.create_index('ix_request_logs_path_status', 'request_logs', ['path', 'status_code'])
    
    # ── Query Logs (Phase 4D - Database Performance) ─────────────────────────
    op.create_table(
        'query_logs',
        sa.Column('log_id', sa.String(36), nullable=False),
        sa.Column('tenant_id', sa.String(36), nullable=True),
        sa.Column('query_type', sa.String(10), nullable=False),  # SELECT, INSERT, UPDATE, DELETE
        sa.Column('table_name', sa.String(100), nullable=False),
        sa.Column('duration_ms', sa.Float(), nullable=False),
        sa.Column('rows_affected', sa.Integer(), nullable=True),
        sa.Column('query_hash', sa.String(64), nullable=True),
        sa.Column('error', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint('log_id'),
    )
    op.create_index('ix_query_logs_table_duration', 'query_logs', ['table_name', 'duration_ms'])
    op.create_index('ix_query_logs_tenant', 'query_logs', ['tenant_id'])
    
    # ── Compliance Reports (Phase 4B) ────────────────────────────────────────
    op.create_table(
        'compliance_reports',
        sa.Column('report_id', sa.String(36), nullable=False),
        sa.Column('tenant_id', sa.String(36), nullable=False),
        sa.Column('report_type', sa.String(50), nullable=False),  # GDPR, SOC2, NDPA
        sa.Column('content', sa.Text(), nullable=False),  # JSON report
        sa.Column('generated_by', sa.String(36), nullable=False),
        sa.Column('generated_at', sa.DateTime(), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('report_id'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.tenant_id']),
    )
    op.create_index('ix_compliance_reports_tenant_type', 'compliance_reports', ['tenant_id', 'report_type'])
    op.create_index('ix_compliance_reports_generated', 'compliance_reports', ['generated_at'])
    
    # ── Resource ACLs (Phase 4B - Access Control Lists) ──────────────────────
    op.create_table(
        'resource_acls',
        sa.Column('acl_id', sa.String(36), nullable=False),
        sa.Column('tenant_id', sa.String(36), nullable=False),
        sa.Column('resource_type', sa.String(50), nullable=False),  # device, policy, group, etc
        sa.Column('resource_id', sa.String(36), nullable=False),
        sa.Column('principal_type', sa.String(20), nullable=False),  # user, role, group
        sa.Column('principal_id', sa.String(36), nullable=False),
        sa.Column('permission', sa.String(50), nullable=False),  # read, write, delete, admin
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('acl_id'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.tenant_id']),
    )
    op.create_index('ix_acls_tenant_resource', 'resource_acls', ['tenant_id', 'resource_type', 'resource_id'])
    op.create_index('ix_acls_principal', 'resource_acls', ['principal_type', 'principal_id'])
    
    print("[alembic] Phase 4B/4D Compliance & Monitoring infrastructure added successfully")


def downgrade() -> None:
    # Drop new tables
    op.drop_table('resource_acls')
    op.drop_table('compliance_reports')
    op.drop_table('query_logs')
    op.drop_table('request_logs')
    op.drop_table('data_retention_policies')
    
    # Drop new columns from audit_logs
    op.drop_column('audit_logs', 'status')
    op.drop_column('audit_logs', 'error')
    op.drop_column('audit_logs', 'field_changes')
    op.drop_column('audit_logs', 'response_body')
    op.drop_column('audit_logs', 'request_body')
    op.drop_column('audit_logs', 'resource_id')
    op.drop_column('audit_logs', 'resource_type')
    op.drop_column('audit_logs', 'actor_role')
    op.drop_column('audit_logs', 'actor_id')
    
    print("[alembic] Phase 4B/4D rollback complete")
