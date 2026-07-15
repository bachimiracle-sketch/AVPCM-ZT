"""Phase 2: Initial PostgreSQL schema migration.

This migration creates the complete AVPCM-ZT schema optimized for PostgreSQL.

Revision ID: 001
Revises: 
Create Date: 2026-05-29
"""

from alembic import op
import sqlalchemy as sa

# Alembic migration identifiers
revision = '001'
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    """Create all tables for PostgreSQL."""
    
    # ── Device Groups ─────────────────────────────────────────────────────
    op.create_table(
        'device_groups',
        sa.Column('group_id', sa.Text(), nullable=False),
        sa.Column('name', sa.Text(), nullable=False),
        sa.Column('description', sa.Text()),
        sa.Column('parent_group_id', sa.Text()),
        sa.Column('created_by', sa.Text()),
        sa.Column('created_at', sa.DateTime(), server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('group_id'),
        sa.ForeignKeyConstraint(['parent_group_id'], ['device_groups.group_id'])
    )
    op.create_index('idx_groups_parent', 'device_groups', ['parent_group_id'])
    
    # ── Users ────────────────────────────────────────────────────────────
    op.create_table(
        'users',
        sa.Column('user_id', sa.Text(), nullable=False),
        sa.Column('username', sa.Text(), nullable=False, unique=True),
        sa.Column('password_hash', sa.Text(), nullable=False),
        sa.Column('status', sa.Text(), server_default='ACTIVE'),
        sa.Column('role', sa.Text(), server_default='SUPER_ADMIN'),
        sa.Column('group_id', sa.Text()),
        sa.Column('created_at', sa.DateTime(), server_default=sa.func.now()),
        sa.Column('last_login', sa.DateTime()),
        sa.PrimaryKeyConstraint('user_id'),
        sa.ForeignKeyConstraint(['group_id'], ['device_groups.group_id']),
        sa.CheckConstraint("status IN ('ACTIVE','DISABLED')"),
        sa.CheckConstraint("role IN ('SUPER_ADMIN','NETWORK_ADMIN')")
    )
    op.create_index('idx_users_group', 'users', ['group_id'])
    op.create_index('idx_users_username', 'users', ['username'])
    
    # ── Admin Sessions ───────────────────────────────────────────────────
    op.create_table(
        'admin_sessions',
        sa.Column('session_id', sa.Text(), nullable=False),
        sa.Column('user_id', sa.Text(), nullable=False),
        sa.Column('token', sa.Text()),
        sa.Column('token_hash', sa.Text()),
        sa.Column('access_token', sa.Text()),
        sa.Column('refresh_token', sa.Text()),
        sa.Column('created_at', sa.DateTime(), server_default=sa.func.now()),
        sa.Column('expires_at', sa.DateTime()),
        sa.Column('last_activity', sa.DateTime()),
        sa.Column('device_id', sa.Text()),
        sa.Column('ip_address', sa.Text()),
        sa.Column('user_agent', sa.Text()),
        sa.Column('meta', sa.Text(), server_default='{}'),
        sa.PrimaryKeyConstraint('session_id'),
        sa.ForeignKeyConstraint(['user_id'], ['users.user_id'])
    )
    op.create_index('idx_sessions_token', 'admin_sessions', ['token'])
    op.create_index('idx_sessions_user', 'admin_sessions', ['user_id'])
    op.create_index('idx_sessions_expires', 'admin_sessions', ['expires_at'])
    op.create_index('idx_sessions_last_activity', 'admin_sessions', ['last_activity'])
    
    # ── Revoked Tokens ───────────────────────────────────────────────────
    op.create_table(
        'revoked_tokens',
        sa.Column('jti', sa.Text(), nullable=False),
        sa.Column('user_id', sa.Text(), nullable=False),
        sa.Column('revoked_at', sa.DateTime(), server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('jti'),
        sa.ForeignKeyConstraint(['user_id'], ['users.user_id'])
    )
    op.create_index('idx_revoked_tokens_jti', 'revoked_tokens', ['jti'])
    op.create_index('idx_revoked_tokens_user', 'revoked_tokens', ['user_id'])
    
    # ── Devices ──────────────────────────────────────────────────────────
    op.create_table(
        'devices',
        sa.Column('device_id', sa.Text(), nullable=False),
        sa.Column('hostname', sa.Text(), nullable=False),
        sa.Column('ip_address', sa.Text()),
        sa.Column('os_version', sa.Text()),
        sa.Column('agent_version', sa.Text()),
        sa.Column('public_key', sa.Text()),
        sa.Column('status', sa.Text(), server_default='ACTIVE'),
        sa.Column('group_id', sa.Text()),
        sa.Column('created_at', sa.DateTime(), server_default=sa.func.now()),
        sa.Column('last_seen', sa.DateTime()),
        sa.Column('last_heartbeat_seq', sa.Integer(), server_default='0'),
        sa.PrimaryKeyConstraint('device_id'),
        sa.ForeignKeyConstraint(['group_id'], ['device_groups.group_id'])
    )
    op.create_index('idx_devices_group', 'devices', ['group_id'])
    op.create_index('idx_devices_status', 'devices', ['status'])
    op.create_index('idx_devices_hostname', 'devices', ['hostname'])
    
    # ── Device Tokens ────────────────────────────────────────────────────
    op.create_table(
        'device_tokens',
        sa.Column('token_id', sa.Text(), nullable=False),
        sa.Column('device_id', sa.Text(), nullable=False),
        sa.Column('token_hash', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(), server_default=sa.func.now()),
        sa.Column('expires_at', sa.DateTime()),
        sa.Column('revoked', sa.Integer(), server_default='0'),
        sa.PrimaryKeyConstraint('token_id'),
        sa.ForeignKeyConstraint(['device_id'], ['devices.device_id'])
    )
    op.create_index('idx_device_tokens_device', 'device_tokens', ['device_id'])
    op.create_index('idx_device_tokens_hash', 'device_tokens', ['token_hash'])
    
    # ── Enrollment Keys ──────────────────────────────────────────────────
    op.create_table(
        'enrollment_keys',
        sa.Column('key_id', sa.Text(), nullable=False),
        sa.Column('enrollment_key', sa.Text(), nullable=False, unique=True),
        sa.Column('status', sa.Text(), server_default='UNUSED'),
        sa.Column('group_id', sa.Text()),
        sa.Column('created_at', sa.DateTime(), server_default=sa.func.now()),
        sa.Column('expires_at', sa.DateTime()),
        sa.Column('used_at', sa.DateTime()),
        sa.Column('used_by_device_id', sa.Text()),
        sa.Column('created_by_user_id', sa.Text()),
        sa.PrimaryKeyConstraint('key_id'),
        sa.ForeignKeyConstraint(['group_id'], ['device_groups.group_id']),
        sa.ForeignKeyConstraint(['used_by_device_id'], ['devices.device_id']),
        sa.CheckConstraint("status IN ('UNUSED','USED','EXPIRED','REVOKED')")
    )
    op.create_index('idx_enroll_keys_status', 'enrollment_keys', ['status'])
    op.create_index('idx_enroll_keys_group', 'enrollment_keys', ['group_id'])
    op.create_index('idx_enroll_keys_key', 'enrollment_keys', ['enrollment_key'])
    
    # ── Jobs ─────────────────────────────────────────────────────────────
    op.create_table(
        'jobs',
        sa.Column('job_id', sa.Text(), nullable=False),
        sa.Column('device_id', sa.Text(), nullable=False),
        sa.Column('type', sa.Text(), nullable=False),
        sa.Column('status', sa.Text(), server_default='PENDING'),
        sa.Column('payload', sa.Text(), server_default='{}'),
        sa.Column('created_at', sa.DateTime(), server_default=sa.func.now()),
        sa.Column('claimed_at', sa.DateTime()),
        sa.Column('completed_at', sa.DateTime()),
        sa.Column('last_update_at', sa.DateTime(), server_default=sa.func.now()),
        sa.Column('last_message', sa.Text()),
        sa.Column('parent_job_id', sa.Text()),
        sa.PrimaryKeyConstraint('job_id'),
        sa.ForeignKeyConstraint(['device_id'], ['devices.device_id']),
        sa.ForeignKeyConstraint(['parent_job_id'], ['jobs.job_id'])
    )
    op.create_index('idx_jobs_device', 'jobs', ['device_id'])
    op.create_index('idx_jobs_status', 'jobs', ['status'])
    op.create_index('idx_jobs_parent', 'jobs', ['parent_job_id'])
    
    # ── Scans ────────────────────────────────────────────────────────────
    op.create_table(
        'scans',
        sa.Column('scan_id', sa.Text(), nullable=False),
        sa.Column('device_id', sa.Text(), nullable=False),
        sa.Column('scan_type', sa.Text(), nullable=False),
        sa.Column('started_at', sa.DateTime()),
        sa.Column('ended_at', sa.DateTime()),
        sa.Column('status', sa.Text(), server_default='COMPLETED'),
        sa.Column('created_at', sa.DateTime(), server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('scan_id'),
        sa.ForeignKeyConstraint(['device_id'], ['devices.device_id'])
    )
    op.create_index('idx_scans_device', 'scans', ['device_id'])
    
    # ── Findings ─────────────────────────────────────────────────────────
    op.create_table(
        'findings',
        sa.Column('finding_id', sa.Text(), nullable=False),
        sa.Column('scan_id', sa.Text()),
        sa.Column('device_id', sa.Text(), nullable=False),
        sa.Column('cve', sa.Text()),
        sa.Column('severity', sa.Text()),
        sa.Column('cvss', sa.Float()),
        sa.Column('title', sa.Text()),
        sa.Column('affected_component', sa.Text()),
        sa.Column('evidence', sa.Text()),
        sa.Column('fix_available', sa.Integer(), server_default='0'),
        sa.Column('recommended_fix', sa.Text()),
        sa.Column('state', sa.Text(), server_default='OPEN'),
        sa.Column('created_at', sa.DateTime(), server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('finding_id'),
        sa.ForeignKeyConstraint(['scan_id'], ['scans.scan_id']),
        sa.ForeignKeyConstraint(['device_id'], ['devices.device_id']),
        sa.CheckConstraint("severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')"),
        sa.CheckConstraint("state IN ('OPEN','RESOLVED','IGNORED')")
    )
    op.create_index('idx_findings_device', 'findings', ['device_id'])
    op.create_index('idx_findings_state', 'findings', ['state'])
    op.create_index('idx_findings_severity', 'findings', ['severity'])
    
    # ── Audit Logs ───────────────────────────────────────────────────────
    op.create_table(
        'audit_logs',
        sa.Column('log_id', sa.Text(), nullable=False),
        sa.Column('user_id', sa.Text()),
        sa.Column('username', sa.Text()),
        sa.Column('action', sa.Text(), nullable=False),
        sa.Column('target_type', sa.Text()),
        sa.Column('target_id', sa.Text()),
        sa.Column('target_name', sa.Text()),
        sa.Column('detail', sa.Text()),
        sa.Column('ip_address', sa.Text()),
        sa.Column('created_at', sa.DateTime(), server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('log_id')
    )
    op.create_index('idx_audit_user', 'audit_logs', ['user_id'])
    op.create_index('idx_audit_action', 'audit_logs', ['action'])
    op.create_index('idx_audit_time', 'audit_logs', ['created_at'])
    
    print("[alembic] PostgreSQL schema created successfully")


def downgrade():
    """Drop all tables."""
    op.drop_table('audit_logs')
    op.drop_table('findings')
    op.drop_table('scans')
    op.drop_table('jobs')
    op.drop_table('enrollment_keys')
    op.drop_table('device_tokens')
    op.drop_table('devices')
    op.drop_table('revoked_tokens')
    op.drop_table('admin_sessions')
    op.drop_table('users')
    op.drop_table('device_groups')
    print("[alembic] ✓ Schema rolled back")
