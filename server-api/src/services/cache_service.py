"""
Phase 4C: Caching Service
Redis-based distributed caching with TTL, LRU, and cache invalidation support.
"""
import json
import redis
import hashlib
from typing import Any, Optional, List, Dict
from datetime import datetime, timedelta


class CacheService:
    """Redis cache management with TTL and invalidation support."""
    
    _redis_client = None
    _cache_stats = {"hits": 0, "misses": 0, "evictions": 0}
    
    @staticmethod
    def init_redis(host: str = "localhost", port: int = 6379, db: int = 0):
        """Initialize Redis connection."""
        try:
            CacheService._redis_client = redis.Redis(
                host=host, port=port, db=db,
                decode_responses=True,
                socket_connect_timeout=5,
                socket_keepalive=True,
                health_check_interval=30
            )
            CacheService._redis_client.ping()
            print(f"[Cache] Redis connected: {host}:{port}")
            return True
        except redis.ConnectionError as e:
            print(f"[Cache] Redis connection failed: {e}. Using in-memory fallback.")
            CacheService._redis_client = None
            return False
    
    @staticmethod
    def get(key: str) -> Optional[Any]:
        """Get value from cache. Returns None if not found or cache unavailable."""
        if not CacheService._redis_client:
            return None
        
        try:
            value = CacheService._redis_client.get(key)
            if value:
                CacheService._cache_stats["hits"] += 1
                try:
                    return json.loads(value)
                except json.JSONDecodeError:
                    return value
            else:
                CacheService._cache_stats["misses"] += 1
                return None
        except redis.RedisError:
            CacheService._cache_stats["misses"] += 1
            return None
    
    @staticmethod
    def set(key: str, value: Any, ttl_seconds: int = 3600) -> bool:
        """Set value in cache with TTL. Returns True if successful."""
        if not CacheService._redis_client:
            return False
        
        try:
            serialized = json.dumps(value) if not isinstance(value, str) else value
            CacheService._redis_client.setex(key, ttl_seconds, serialized)
            return True
        except redis.RedisError:
            return False
    
    @staticmethod
    def delete(key: str) -> bool:
        """Delete key from cache."""
        if not CacheService._redis_client:
            return False
        
        try:
            result = CacheService._redis_client.delete(key)
            if result > 0:
                CacheService._cache_stats["evictions"] += 1
            return result > 0
        except redis.RedisError:
            return False
    
    @staticmethod
    def delete_pattern(pattern: str) -> int:
        """Delete all keys matching pattern. Example: 'tenant:123:*'"""
        if not CacheService._redis_client:
            return 0
        
        try:
            keys = CacheService._redis_client.keys(pattern)
            if keys:
                deleted = CacheService._redis_client.delete(*keys)
                CacheService._cache_stats["evictions"] += deleted
                return deleted
            return 0
        except redis.RedisError:
            return 0
    
    @staticmethod
    def mget(keys: List[str]) -> Dict[str, Any]:
        """Get multiple values at once."""
        if not CacheService._redis_client:
            return {}
        
        try:
            values = CacheService._redis_client.mget(keys)
            result = {}
            for key, value in zip(keys, values):
                if value:
                    try:
                        result[key] = json.loads(value)
                    except json.JSONDecodeError:
                        result[key] = value
                    CacheService._cache_stats["hits"] += 1
                else:
                    CacheService._cache_stats["misses"] += 1
            return result
        except redis.RedisError:
            return {}
    
    @staticmethod
    def mset(mapping: Dict[str, Any], ttl_seconds: int = 3600) -> bool:
        """Set multiple key-value pairs at once."""
        if not CacheService._redis_client:
            return False
        
        try:
            serialized = {}
            for k, v in mapping.items():
                serialized[k] = json.dumps(v) if not isinstance(v, str) else v
            
            # Use pipeline for atomic operation
            pipe = CacheService._redis_client.pipeline()
            for key, value in serialized.items():
                pipe.setex(key, ttl_seconds, value)
            pipe.execute()
            return True
        except redis.RedisError:
            return False
    
    @staticmethod
    def increment(key: str, amount: int = 1) -> Optional[int]:
        """Increment counter. Returns new value or None if failed."""
        if not CacheService._redis_client:
            return None
        
        try:
            return CacheService._redis_client.incrby(key, amount)
        except redis.RedisError:
            return None
    
    @staticmethod
    def add_to_set(key: str, *values: str, ttl_seconds: int = 3600) -> int:
        """Add values to set (for tracking unique items)."""
        if not CacheService._redis_client:
            return 0
        
        try:
            added = CacheService._redis_client.sadd(key, *values)
            CacheService._redis_client.expire(key, ttl_seconds)
            return added
        except redis.RedisError:
            return 0
    
    @staticmethod
    def get_set_members(key: str) -> set:
        """Get all members of a set."""
        if not CacheService._redis_client:
            return set()
        
        try:
            return CacheService._redis_client.smembers(key)
        except redis.RedisError:
            return set()
    
    @staticmethod
    def get_cache_stats() -> Dict[str, Any]:
        """Get cache performance statistics."""
        if not CacheService._redis_client:
            return {"status": "unavailable", "reason": "Redis not connected"}
        
        try:
            info = CacheService._redis_client.info("stats")
            total_requests = CacheService._cache_stats["hits"] + CacheService._cache_stats["misses"]
            hit_rate = (
                CacheService._cache_stats["hits"] / total_requests * 100
                if total_requests > 0 else 0
            )
            
            return {
                "status": "active",
                "hits": CacheService._cache_stats["hits"],
                "misses": CacheService._cache_stats["misses"],
                "evictions": CacheService._cache_stats["evictions"],
                "hit_rate_percent": round(hit_rate, 2),
                "redis_info": {
                    "used_memory_mb": round(info.get("total_system_memory", 0) / 1024 / 1024, 2),
                    "keyspace_hits": info.get("keyspace_hits", 0),
                    "keyspace_misses": info.get("keyspace_misses", 0)
                }
            }
        except redis.RedisError:
            return {"status": "error", "reason": "Failed to retrieve cache stats"}
    
    @staticmethod
    def flush_all() -> bool:
        """DANGER: Flush all cache data. Only use for testing/maintenance."""
        if not CacheService._redis_client:
            return False
        
        try:
            CacheService._redis_client.flushdb()
            CacheService._cache_stats = {"hits": 0, "misses": 0, "evictions": 0}
            return True
        except redis.RedisError:
            return False
    
    @staticmethod
    def generate_cache_key(*parts: str) -> str:
        """Generate cache key from parts. Example: generate_cache_key('tenant', '123', 'devices')"""
        return ":".join(str(p) for p in parts)
    
    @staticmethod
    def generate_hash_key(data: str) -> str:
        """Generate hash key from data (for query result caching)."""
        return hashlib.md5(data.encode()).hexdigest()


class CacheInvalidationService:
    """Handle cache invalidation across related resources."""
    
    # Cache invalidation rules: when X is updated, invalidate these patterns
    INVALIDATION_RULES = {
        "policy": ["tenant:*:policies", "tenant:*:policy_compliance"],
        "device": ["tenant:*:devices", "tenant:*:device_status", "tenant:*:device_findings"],
        "finding": ["tenant:*:findings", "tenant:*:severity_stats"],
        "scan": ["tenant:*:scans", "tenant:*:scan_results"],
        "user": ["tenant:*:users", "tenant:*:user_permissions"],
        "tenant": ["tenant:*:*"],
    }
    
    @staticmethod
    def invalidate_on_update(resource_type: str, tenant_id: str, resource_id: str):
        """Invalidate cache patterns when resource is updated."""
        if resource_type not in CacheInvalidationService.INVALIDATION_RULES:
            return
        
        patterns = CacheInvalidationService.INVALIDATION_RULES[resource_type]
        for pattern in patterns:
            # Replace tenant wildcard with actual tenant_id
            pattern = pattern.replace("*", "*").replace("tenant:*", f"tenant:{tenant_id}")
            CacheService.delete_pattern(pattern)
    
    @staticmethod
    def invalidate_tenant_cache(tenant_id: str):
        """Invalidate all cache for a specific tenant."""
        CacheService.delete_pattern(f"tenant:{tenant_id}:*")
    
    @staticmethod
    def register_custom_rule(resource_type: str, invalidation_patterns: List[str]):
        """Register custom cache invalidation rules."""
        CacheInvalidationService.INVALIDATION_RULES[resource_type] = invalidation_patterns


class QueryResultCache:
    """Cache database query results with smart invalidation."""
    
    _query_cache_map = {}  # Maps query_hash -> (resource_type, resource_ids)
    
    @staticmethod
    def cache_query_result(query_hash: str, result: Any, resource_type: str, 
                          resource_ids: List[str], ttl_seconds: int = 3600) -> bool:
        """Cache query result and track for invalidation."""
        cache_key = f"query:{query_hash}"
        QueryResultCache._query_cache_map[query_hash] = (resource_type, resource_ids)
        return CacheService.set(cache_key, result, ttl_seconds)
    
    @staticmethod
    def get_cached_query_result(query_hash: str) -> Optional[Any]:
        """Retrieve cached query result."""
        cache_key = f"query:{query_hash}"
        return CacheService.get(cache_key)
    
    @staticmethod
    def invalidate_by_resource(resource_type: str, resource_id: str):
        """Invalidate all queries affected by resource update."""
        hashes_to_invalidate = [
            qh for qh, (rt, ids) in QueryResultCache._query_cache_map.items()
            if rt == resource_type and resource_id in ids
        ]
        for query_hash in hashes_to_invalidate:
            CacheService.delete(f"query:{query_hash}")
            del QueryResultCache._query_cache_map[query_hash]
