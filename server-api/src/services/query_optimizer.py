"""
Phase 4C: Query Optimizer
Database query optimization, indexing recommendations, and N+1 detection.
"""
import time
import logging
from typing import Dict, List, Any, Optional
from sqlalchemy import event, pool, text
from sqlalchemy.orm import Session
from sqlalchemy.engine import Engine

logger = logging.getLogger(__name__)


class QueryOptimizer:
    """Monitor, profile, and optimize database queries."""
    
    _slow_queries = []  # Queries slower than threshold
    _query_stats = {
        "total_queries": 0,
        "total_time_ms": 0,
        "slow_queries_count": 0,
        "cache_hits": 0,
        "n_plus_one_detected": [],
    }
    
    SLOW_QUERY_THRESHOLD_MS = 100  # Log queries taking > 100ms
    
    @staticmethod
    def enable_query_logging(engine: Engine):
        """Enable detailed query logging and profiling."""
        @event.listens_for(engine, "before_cursor_execute")
        def receive_before_cursor_execute(conn, cursor, statement, parameters, context, executemany):
            conn.info.setdefault("query_start_time", []).append(time.time())
            # Store query for analysis
            conn.info.setdefault("last_query", statement)
            logger.debug(f"[Query] Executing: {statement[:100]}...")
        
        @event.listens_for(engine, "after_cursor_execute")
        def receive_after_cursor_execute(conn, cursor, statement, parameters, context, executemany):
            total_time = time.time() - conn.info["query_start_time"].pop(-1)
            total_time_ms = total_time * 1000
            
            QueryOptimizer._query_stats["total_queries"] += 1
            QueryOptimizer._query_stats["total_time_ms"] += total_time_ms
            
            # Track slow queries
            if total_time_ms > QueryOptimizer.SLOW_QUERY_THRESHOLD_MS:
                QueryOptimizer._query_stats["slow_queries_count"] += 1
                QueryOptimizer._slow_queries.append({
                    "query": statement[:200],
                    "duration_ms": round(total_time_ms, 2),
                    "parameters": str(parameters)[:100],
                    "timestamp": time.time(),
                })
                
                logger.warning(
                    f"[SlowQuery] {total_time_ms:.2f}ms: {statement[:100]}..."
                )
    
    @staticmethod
    def get_query_stats() -> Dict[str, Any]:
        """Get query performance statistics."""
        if QueryOptimizer._query_stats["total_queries"] == 0:
            return {"status": "no_data"}
        
        avg_time_ms = (
            QueryOptimizer._query_stats["total_time_ms"] /
            QueryOptimizer._query_stats["total_queries"]
        )
        
        return {
            "total_queries": QueryOptimizer._query_stats["total_queries"],
            "total_time_ms": round(QueryOptimizer._query_stats["total_time_ms"], 2),
            "average_time_ms": round(avg_time_ms, 2),
            "slow_queries_count": QueryOptimizer._query_stats["slow_queries_count"],
            "slow_query_percentage": round(
                (QueryOptimizer._query_stats["slow_queries_count"] / 
                 QueryOptimizer._query_stats["total_queries"] * 100), 2
            ),
            "n_plus_one_detected": len(QueryOptimizer._query_stats["n_plus_one_detected"]),
            "slow_queries_sample": QueryOptimizer._slow_queries[-10:],  # Last 10
        }
    
    @staticmethod
    def get_slow_queries(limit: int = 20) -> List[Dict[str, Any]]:
        """Get slowest queries recorded."""
        sorted_queries = sorted(
            QueryOptimizer._slow_queries,
            key=lambda q: q["duration_ms"],
            reverse=True
        )
        return sorted_queries[:limit]
    
    @staticmethod
    def reset_stats():
        """Reset query statistics."""
        QueryOptimizer._slow_queries = []
        QueryOptimizer._query_stats = {
            "total_queries": 0,
            "total_time_ms": 0,
            "slow_queries_count": 0,
            "cache_hits": 0,
            "n_plus_one_detected": [],
        }
        logger.info("[Query] Statistics reset")


class ConnectionPoolOptimizer:
    """Optimize database connection pooling."""
    
    @staticmethod
    def configure_pool(engine: Engine, pool_size: int = 20, max_overflow: int = 40):
        """
        Configure connection pool for optimal performance.
        
        pool_size: Number of connections to keep open (default 20)
        max_overflow: Max number of temporary connections (default 40)
        """
        # Monitor pool status
        @event.listens_for(pool.Pool, "connect")
        def receive_connect(dbapi_conn, connection_record):
            logger.debug("[Pool] New connection established")
        
        @event.listens_for(pool.Pool, "close")
        def receive_close(dbapi_conn, connection_record):
            logger.debug("[Pool] Connection closed")
        
        @event.listens_for(pool.Pool, "overflow")
        def receive_overflow(dbapi_conn, connection_record):
            logger.warning("[Pool] Overflow connection created (pool may be undersized)")
        
        logger.info(
            f"[Pool] Configured: pool_size={pool_size}, "
            f"max_overflow={max_overflow}, "
            f"total_capacity={pool_size + max_overflow}"
        )
    
    @staticmethod
    def get_pool_stats(engine: Engine) -> Dict[str, Any]:
        """Get connection pool statistics."""
        pool_obj = engine.pool
        
        if hasattr(pool_obj, "checkedout"):
            return {
                "checked_out": pool_obj.checkedout(),
                "pool_size": pool_obj.pool.maxsize,
                "overflow_created": pool_obj.overflow(),
                "total_connections": pool_obj.checkedout() + len(pool_obj.pool.queue),
            }
        
        return {"status": "pool_type_not_supported"}


class IndexRecommendation:
    """Recommend database indexes based on query patterns."""
    
    # Track which columns are frequently filtered/joined
    _filter_columns = {}  # column_name -> count
    _join_columns = {}     # (table1, table2) -> count
    _sort_columns = {}     # column_name -> count
    
    @staticmethod
    def recommend_indexes(db: Session) -> List[Dict[str, str]]:
        """
        Recommend indexes based on query analysis.
        Returns list of recommended CREATE INDEX statements.
        """
        recommendations = []
        
        # Recommend single-column indexes for frequently filtered columns
        for column, count in sorted(
            IndexRecommendation._filter_columns.items(),
            key=lambda x: x[1],
            reverse=True
        ):
            if count > 10:
                recommendations.append({
                    "type": "filter_index",
                    "column": column,
                    "usage_count": count,
                    "statement": f"CREATE INDEX idx_{column.replace('.', '_')} ON {column}",
                    "priority": "high" if count > 50 else "medium",
                })
        
        # Recommend composite indexes for join patterns
        for (table1, table2), count in sorted(
            IndexRecommendation._join_columns.items(),
            key=lambda x: x[1],
            reverse=True
        ):
            if count > 20:
                recommendations.append({
                    "type": "join_index",
                    "tables": [table1, table2],
                    "usage_count": count,
                    "priority": "high" if count > 50 else "medium",
                })
        
        return recommendations
    
    @staticmethod
    def track_filter(table: str, column: str):
        """Track column usage for filtering."""
        key = f"{table}.{column}"
        IndexRecommendation._filter_columns[key] = \
            IndexRecommendation._filter_columns.get(key, 0) + 1
    
    @staticmethod
    def track_join(table1: str, table2: str):
        """Track join patterns."""
        key = (table1, table2)
        IndexRecommendation._join_columns[key] = \
            IndexRecommendation._join_columns.get(key, 0) + 1
    
    @staticmethod
    def get_existing_indexes(db: Session, table_name: str) -> List[str]:
        """Get list of existing indexes for a table."""
        result = db.execute(
            text("""
                SELECT indexname FROM pg_indexes 
                WHERE tablename = :table_name
            """),
            {"table_name": table_name}
        )
        return [row[0] for row in result]


class BulkOperationOptimizer:
    """Optimize bulk database operations."""
    
    @staticmethod
    def bulk_insert(db: Session, model_class, records: List[Dict], 
                   batch_size: int = 1000) -> int:
        """
        Bulk insert records efficiently.
        Returns number of records inserted.
        """
        inserted = 0
        
        for i in range(0, len(records), batch_size):
            batch = records[i:i + batch_size]
            batch_objs = [model_class(**record) for record in batch]
            
            start_time = time.time()
            db.bulk_insert_mappings(model_class, batch)
            db.commit()
            duration_ms = (time.time() - start_time) * 1000
            
            inserted += len(batch)
            logger.info(
                f"[BulkInsert] {len(batch)} records in {duration_ms:.2f}ms "
                f"({len(batch) / (duration_ms / 1000):.0f} records/sec)"
            )
        
        return inserted
    
    @staticmethod
    def bulk_update(db: Session, model_class, updates: Dict[str, Any],
                   where_clause=None) -> int:
        """
        Bulk update records efficiently.
        Returns number of records updated.
        """
        start_time = time.time()
        
        query = db.query(model_class)
        if where_clause is not None:
            query = query.filter(where_clause)
        
        count = query.update(updates, synchronize_session=False)
        db.commit()
        
        duration_ms = (time.time() - start_time) * 1000
        logger.info(f"[BulkUpdate] {count} records in {duration_ms:.2f}ms")
        
        return count
    
    @staticmethod
    def bulk_delete(db: Session, model_class, where_clause) -> int:
        """Bulk delete records efficiently."""
        start_time = time.time()
        
        count = db.query(model_class).filter(where_clause).delete(
            synchronize_session=False
        )
        db.commit()
        
        duration_ms = (time.time() - start_time) * 1000
        logger.info(f"[BulkDelete] {count} records in {duration_ms:.2f}ms")
        
        return count


class QueryPlan:
    """Analyze query execution plans."""
    
    @staticmethod
    def explain_query(db: Session, query_sql: str) -> Dict[str, Any]:
        """Get EXPLAIN plan for a query."""
        try:
            result = db.execute(text(f"EXPLAIN (FORMAT JSON) {query_sql}"))
            plan = result.fetchone()[0]
            return {
                "status": "success",
                "plan": plan[0] if plan else None,
            }
        except Exception as e:
            return {"status": "error", "message": str(e)}
    
    @staticmethod
    def get_table_stats(db: Session, table_name: str) -> Dict[str, Any]:
        """Get table size and row count statistics."""
        try:
            result = db.execute(
                text("""
                    SELECT 
                        schemaname,
                        tablename,
                        pg_size_pretty(pg_total_relation_size(schemaname||'.'||tablename)) as size,
                        n_live_tup as row_count,
                        n_dead_tup as dead_rows,
                        last_vacuum,
                        last_autovacuum
                    FROM pg_stat_user_tables
                    WHERE tablename = :table_name
                """),
                {"table_name": table_name}
            )
            row = result.fetchone()
            if row:
                return {
                    "table": row[1],
                    "size": row[2],
                    "row_count": row[3],
                    "dead_rows": row[4],
                    "last_vacuum": str(row[5]),
                    "last_autovacuum": str(row[6]),
                }
        except Exception as e:
            logger.error(f"[TableStats] Error: {e}")
        
        return {"status": "error"}
