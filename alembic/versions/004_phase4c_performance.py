"""
Alembic Migration 004: Phase 4C - Performance Optimization
Database schema for caching, job tracking, and performance metrics.
"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '004'
down_revision = '003'
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create Phase 4C performance optimization tables."""
    
    # Cache metadata table (for tracking cache entries and stats)
    op.create_table(
        'cache_metadata',
        sa.Column('cache_id', sa.String(36), primary_key=True),
        sa.Column('tenant_id', sa.String(36), nullable=False, index=True),
        sa.Column('key', sa.String(200), nullable=False, index=True),
        sa.Column('key_hash', sa.String(32), nullable=False),
        sa.Column('value_type', sa.String(50), nullable=False),  # json, string, int, etc.
        sa.Column('value_size_bytes', sa.Integer),
        sa.Column('hit_count', sa.Integer, default=0),
        sa.Column('miss_count', sa.Integer, default=0),
        sa.Column('last_accessed_at', sa.DateTime),
        sa.Column('created_at', sa.DateTime, default=sa.func.now()),
        sa.Column('expires_at', sa.DateTime),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.tenant_id'], ondelete='CASCADE'),
    )
    op.create_index('ix_cache_metadata_tenant_expires', 'cache_metadata', ['tenant_id', 'expires_at'])
    op.create_index('ix_cache_metadata_key_hash', 'cache_metadata', ['key_hash'])
    
    # Background job tracking
    op.create_table(
        'background_jobs',
        sa.Column('job_id', sa.String(36), primary_key=True),
        sa.Column('tenant_id', sa.String(36), nullable=False, index=True),
        sa.Column('user_id', sa.String(36), nullable=True),
        sa.Column('job_type', sa.String(100), nullable=False),  # scan, patch, compliance_check, etc.
        sa.Column('status', sa.String(20), nullable=False),  # queued, started, completed, failed
        sa.Column('priority', sa.Integer, default=5),  # 0=highest, 10=lowest
        sa.Column('progress_percent', sa.Integer, default=0),
        sa.Column('result', sa.Text),  # JSON result data
        sa.Column('error', sa.Text),  # Error message if failed
        sa.Column('parameters', sa.Text),  # JSON parameters passed to job
        sa.Column('retry_count', sa.Integer, default=0),
        sa.Column('max_retries', sa.Integer, default=3),
        sa.Column('queued_at', sa.DateTime, default=sa.func.now()),
        sa.Column('started_at', sa.DateTime),
        sa.Column('completed_at', sa.DateTime),
        sa.Column('expires_at', sa.DateTime),  # Auto-delete after expiry
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.tenant_id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['user_id'], ['users.user_id'], ondelete='SET NULL'),
    )
    op.create_index('ix_background_jobs_tenant_status', 'background_jobs', ['tenant_id', 'status'])
    op.create_index('ix_background_jobs_type_status', 'background_jobs', ['job_type', 'status'])
    op.create_index('ix_background_jobs_user_id', 'background_jobs', ['user_id'])
    
    # Query performance tracking
    op.create_table(
        'query_performance',
        sa.Column('query_id', sa.String(36), primary_key=True),
        sa.Column('tenant_id', sa.String(36), nullable=False, index=True),
        sa.Column('query_hash', sa.String(32), nullable=False, index=True),
        sa.Column('query_text', sa.Text, nullable=False),
        sa.Column('table_name', sa.String(100)),
        sa.Column('operation_type', sa.String(20), nullable=False),  # SELECT, INSERT, UPDATE, DELETE
        sa.Column('duration_ms', sa.Float, nullable=False),
        sa.Column('rows_affected', sa.Integer),
        sa.Column('execution_count', sa.Integer, default=1),
        sa.Column('slow_query', sa.Boolean, default=False),  # True if > 100ms
        sa.Column('indexes_used', sa.String(200)),  # Comma-separated index names
        sa.Column('full_table_scan', sa.Boolean, default=False),
        sa.Column('created_at', sa.DateTime, default=sa.func.now()),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.tenant_id'], ondelete='CASCADE'),
    )
    op.create_index('ix_query_performance_tenant_hash', 'query_performance', ['tenant_id', 'query_hash'])
    op.create_index('ix_query_performance_slow_query', 'query_performance', ['slow_query', 'created_at'])
    
    # Index recommendations based on usage patterns
    op.create_table(
        'index_recommendations',
        sa.Column('recommendation_id', sa.String(36), primary_key=True),
        sa.Column('tenant_id', sa.String(36), nullable=False, index=True),
        sa.Column('table_name', sa.String(100), nullable=False),
        sa.Column('column_names', sa.String(500), nullable=False),  # Comma-separated
        sa.Column('index_type', sa.String(50), nullable=False),  # btree, hash, gin, gist
        sa.Column('reason', sa.String(500), nullable=False),  # Why this index is recommended
        sa.Column('estimated_impact', sa.String(20)),  # high, medium, low
        sa.Column('query_improvement_percent', sa.Integer),
        sa.Column('implementation_sql', sa.Text),
        sa.Column('is_implemented', sa.Boolean, default=False),
        sa.Column('created_at', sa.DateTime, default=sa.func.now()),
        sa.Column('implemented_at', sa.DateTime),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.tenant_id'], ondelete='CASCADE'),
    )
    op.create_index('ix_index_recommendations_implemented', 'index_recommendations', ['is_implemented'])
    
    # Performance baseline for comparison
    op.create_table(
        'performance_baselines',
        sa.Column('baseline_id', sa.String(36), primary_key=True),
        sa.Column('tenant_id', sa.String(36), nullable=False, index=True),
        sa.Column('baseline_type', sa.String(100), nullable=False),  # endpoint, query, operation
        sa.Column('endpoint', sa.String(200)),  # For endpoint baselines
        sa.Column('operation', sa.String(100)),  # For operation baselines
        sa.Column('avg_duration_ms', sa.Float),
        sa.Column('p50_duration_ms', sa.Float),
        sa.Column('p95_duration_ms', sa.Float),
        sa.Column('p99_duration_ms', sa.Float),
        sa.Column('sample_count', sa.Integer),
        sa.Column('baseline_date', sa.DateTime, default=sa.func.now()),
        sa.Column('created_at', sa.DateTime, default=sa.func.now()),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.tenant_id'], ondelete='CASCADE'),
    )
    op.create_index('ix_performance_baselines_type', 'performance_baselines', ['baseline_type', 'tenant_id'])
    
    # Cache statistics aggregation
    op.create_table(
        'cache_statistics',
        sa.Column('stat_id', sa.String(36), primary_key=True),
        sa.Column('tenant_id', sa.String(36), nullable=False, index=True),
        sa.Column('period', sa.String(20), nullable=False),  # hourly, daily, weekly
        sa.Column('hit_count', sa.Integer, default=0),
        sa.Column('miss_count', sa.Integer, default=0),
        sa.Column('eviction_count', sa.Integer, default=0),
        sa.Column('total_memory_mb', sa.Float),
        sa.Column('avg_entry_size_bytes', sa.Integer),
        sa.Column('hit_rate_percent', sa.Float),
        sa.Column('recorded_at', sa.DateTime, default=sa.func.now()),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.tenant_id'], ondelete='CASCADE'),
    )
    op.create_index('ix_cache_statistics_period', 'cache_statistics', ['period', 'tenant_id', 'recorded_at'])
    
    # RLS policies for all new Phase 4C tables
    op.execute("""
        ALTER TABLE cache_metadata ENABLE ROW LEVEL SECURITY;
        CREATE POLICY cache_metadata_isolation ON cache_metadata
            USING (tenant_id = current_setting('app.tenant_id')::uuid)
            WITH CHECK (tenant_id = current_setting('app.tenant_id')::uuid);
    """)
    
    op.execute("""
        ALTER TABLE background_jobs ENABLE ROW LEVEL SECURITY;
        CREATE POLICY background_jobs_isolation ON background_jobs
            USING (tenant_id = current_setting('app.tenant_id')::uuid)
            WITH CHECK (tenant_id = current_setting('app.tenant_id')::uuid);
    """)
    
    op.execute("""
        ALTER TABLE query_performance ENABLE ROW LEVEL SECURITY;
        CREATE POLICY query_performance_isolation ON query_performance
            USING (tenant_id = current_setting('app.tenant_id')::uuid)
            WITH CHECK (tenant_id = current_setting('app.tenant_id')::uuid);
    """)
    
    op.execute("""
        ALTER TABLE index_recommendations ENABLE ROW LEVEL SECURITY;
        CREATE POLICY index_recommendations_isolation ON index_recommendations
            USING (tenant_id = current_setting('app.tenant_id')::uuid)
            WITH CHECK (tenant_id = current_setting('app.tenant_id')::uuid);
    """)
    
    op.execute("""
        ALTER TABLE performance_baselines ENABLE ROW LEVEL SECURITY;
        CREATE POLICY performance_baselines_isolation ON performance_baselines
            USING (tenant_id = current_setting('app.tenant_id')::uuid)
            WITH CHECK (tenant_id = current_setting('app.tenant_id')::uuid);
    """)
    
    op.execute("""
        ALTER TABLE cache_statistics ENABLE ROW LEVEL SECURITY;
        CREATE POLICY cache_statistics_isolation ON cache_statistics
            USING (tenant_id = current_setting('app.tenant_id')::uuid)
            WITH CHECK (tenant_id = current_setting('app.tenant_id')::uuid);
    """)
    
    print("[alembic] Phase 4C Performance Optimization infrastructure added successfully")


def downgrade() -> None:
    """Rollback Phase 4C tables."""
    op.drop_table('cache_statistics')
    op.drop_table('performance_baselines')
    op.drop_table('index_recommendations')
    op.drop_table('query_performance')
    op.drop_table('background_jobs')
    op.drop_table('cache_metadata')
    print("[alembic] Phase 4C tables removed")
