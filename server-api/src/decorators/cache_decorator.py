"""
Phase 4C: Cache Decorators
Decorators for easy caching of API endpoints and function results.
"""
import functools
import hashlib
import json
from typing import Optional, Callable, Any
from src.services.cache_service import CacheService, CacheInvalidationService
import logging

logger = logging.getLogger(__name__)


def cached(ttl_seconds: int = 3600, key_prefix: str = ""):
    """
    Decorator to cache function results.
    
    Usage:
        @cached(ttl_seconds=300, key_prefix="tenant:123")
        def get_devices(device_id):
            return db.query(Device).filter(Device.id == device_id).first()
    """
    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapper(*args, **kwargs) -> Any:
            # Generate cache key from function name and arguments
            cache_key = _generate_cache_key(func.__name__, args, kwargs, key_prefix)
            
            # Try to get from cache
            cached_value = CacheService.get(cache_key)
            if cached_value is not None:
                logger.debug(f"[Cache] Hit: {func.__name__} -> {cache_key}")
                return cached_value
            
            # Execute function and cache result
            result = func(*args, **kwargs)
            success = CacheService.set(cache_key, result, ttl_seconds)
            if success:
                logger.debug(f"[Cache] Set: {func.__name__} -> {cache_key} (TTL: {ttl_seconds}s)")
            
            return result
        
        # Attach cache control methods
        wrapper.cache_clear = lambda: CacheService.delete(
            _generate_cache_key(func.__name__, (), {}, key_prefix)
        )
        wrapper.cache_key = lambda *a, **k: _generate_cache_key(func.__name__, a, k, key_prefix)
        
        return wrapper
    return decorator


def cache_invalidate_on(resource_type: str, resource_id_arg: int = 1):
    """
    Decorator to invalidate cache after resource modification.
    
    Usage:
        @cache_invalidate_on("policy", resource_id_arg=1)
        def update_policy(policy_id, tenant_id, name):
            # Update policy in database
            return policy
    
    This invalidates all cache patterns related to that policy.
    """
    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapper(*args, **kwargs) -> Any:
            # Get resource_id from function arguments
            resource_id = args[resource_id_arg] if resource_id_arg < len(args) else None
            
            # Get tenant_id (usually in kwargs or args)
            tenant_id = kwargs.get("tenant_id") or _extract_tenant_id(args, kwargs)
            
            # Execute function
            result = func(*args, **kwargs)
            
            # Invalidate related cache
            if tenant_id and resource_id:
                CacheInvalidationService.invalidate_on_update(
                    resource_type, tenant_id, str(resource_id)
                )
                logger.info(f"[Cache] Invalidated: {resource_type} ({resource_id}) for tenant {tenant_id}")
            
            return result
        return wrapper
    return decorator


def cache_list(ttl_seconds: int = 600, filter_keys: list = None):
    """
    Decorator for caching list queries with smart invalidation.
    Cache is invalidated when items are added/removed.
    
    Usage:
        @cache_list(ttl_seconds=300, filter_keys=["status", "severity"])
        def get_findings(tenant_id, status=None, severity=None):
            query = db.query(Finding).filter(Finding.tenant_id == tenant_id)
            if status:
                query = query.filter(Finding.status == status)
            if severity:
                query = query.filter(Finding.severity == severity)
            return query.all()
    """
    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapper(*args, **kwargs) -> Any:
            # Build cache key including filter parameters
            filter_values = {}
            if filter_keys:
                for key in filter_keys:
                    filter_values[key] = kwargs.get(key)
            
            cache_key = _generate_cache_key(func.__name__, args, filter_values)
            
            # Try cache
            cached_value = CacheService.get(cache_key)
            if cached_value is not None:
                logger.debug(f"[Cache] List hit: {func.__name__}")
                return cached_value
            
            # Execute and cache
            result = func(*args, **kwargs)
            CacheService.set(cache_key, result, ttl_seconds)
            logger.debug(f"[Cache] List cached: {func.__name__} ({len(result)} items)")
            
            return result
        return wrapper
    return decorator


def rate_limited_cache(max_calls: int = 100, window_seconds: int = 60):
    """
    Decorator to rate-limit and cache expensive function calls.
    
    Usage:
        @rate_limited_cache(max_calls=10, window_seconds=60)
        def expensive_computation(data):
            # CPU-intensive operation
            return result
    """
    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapper(*args, **kwargs) -> Any:
            cache_key = _generate_cache_key(func.__name__, args, kwargs)
            rate_key = f"ratelimit:{cache_key}"
            
            # Check rate limit
            call_count = CacheService.get(rate_key)
            if call_count and int(call_count) >= max_calls:
                logger.warning(f"[RateLimit] Exceeded for {func.__name__}")
                # Return cached value or raise
                cached = CacheService.get(cache_key)
                if cached:
                    return cached
                raise Exception(f"Rate limit exceeded for {func.__name__}")
            
            # Increment call counter
            CacheService.increment(rate_key)
            CacheService._redis_client.expire(rate_key, window_seconds)
            
            # Execute and cache
            result = func(*args, **kwargs)
            CacheService.set(cache_key, result, window_seconds)
            
            return result
        return wrapper
    return decorator


def async_cached(ttl_seconds: int = 3600):
    """
    Decorator for caching async function results.
    
    Usage:
        @async_cached(ttl_seconds=300)
        async def get_device_status(device_id):
            return await agent_client.get_status(device_id)
    """
    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        async def wrapper(*args, **kwargs) -> Any:
            cache_key = _generate_cache_key(func.__name__, args, kwargs)
            
            # Try cache
            cached_value = CacheService.get(cache_key)
            if cached_value is not None:
                logger.debug(f"[Cache] Async hit: {func.__name__}")
                return cached_value
            
            # Execute and cache
            result = await func(*args, **kwargs)
            CacheService.set(cache_key, result, ttl_seconds)
            
            return result
        return wrapper
    return decorator


def memoize(func: Callable) -> Callable:
    """
    In-memory memoization for pure functions (no side effects).
    Uses function-local cache (not Redis).
    
    Usage:
        @memoize
        def expensive_calculation(n):
            return sum(range(n))
    """
    cache = {}
    
    @functools.wraps(func)
    def wrapper(*args, **kwargs) -> Any:
        key = (args, tuple(sorted(kwargs.items())))
        try:
            key_hashable = json.dumps(key, default=str)
            if key_hashable in cache:
                logger.debug(f"[Memoize] Hit: {func.__name__}")
                return cache[key_hashable]
            
            result = func(*args, **kwargs)
            cache[key_hashable] = result
            return result
        except (TypeError, ValueError):
            # If not hashable, just execute
            return func(*args, **kwargs)
    
    wrapper.cache_clear = lambda: cache.clear()
    wrapper.cache_info = lambda: {"size": len(cache), "keys": list(cache.keys())}
    
    return wrapper


def batch_cached(batch_size: int = 100, ttl_seconds: int = 3600):
    """
    Decorator for batching and caching multiple related queries.
    Reduces N+1 query problems.
    
    Usage:
        @batch_cached(batch_size=100)
        def get_devices_batch(device_ids: list):
            return db.query(Device).filter(Device.id.in_(device_ids)).all()
    """
    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapper(items: list, *args, **kwargs) -> Any:
            if not items:
                return []
            
            # Check cache for existing items
            cache_keys = [_generate_cache_key(func.__name__, [item]) for item in items]
            cached_items = CacheService.mget(cache_keys)
            
            # Identify missing items
            missing_items = [
                item for item in items
                if _generate_cache_key(func.__name__, [item]) not in cached_items
            ]
            
            if missing_items:
                # Fetch missing items in batches
                results = {}
                for i in range(0, len(missing_items), batch_size):
                    batch = missing_items[i:i + batch_size]
                    batch_results = func(batch, *args, **kwargs)
                    results.update(batch_results)
                    
                    # Cache individual items
                    for item_id, item_data in batch_results.items():
                        cache_key = _generate_cache_key(func.__name__, [item_id])
                        CacheService.set(cache_key, item_data, ttl_seconds)
                
                # Combine cached and newly fetched
                all_results = {**cached_items, **results}
            else:
                all_results = cached_items
            
            return all_results
        return wrapper
    return decorator


def _generate_cache_key(func_name: str, args: tuple, kwargs: dict, 
                       prefix: str = "") -> str:
    """Generate a cache key from function name and arguments."""
    key_parts = [func_name]
    
    if prefix:
        key_parts.insert(0, prefix)
    
    # Add non-sensitive arguments
    for arg in args:
        if isinstance(arg, (str, int, float, bool)):
            key_parts.append(str(arg))
    
    # Add kwargs
    for k, v in sorted(kwargs.items()):
        if not k.startswith("_") and isinstance(v, (str, int, float, bool)):
            key_parts.append(f"{k}={v}")
    
    key_string = ":".join(key_parts)
    
    # Hash if too long
    if len(key_string) > 200:
        key_hash = hashlib.md5(key_string.encode()).hexdigest()
        return f"cache:{key_hash}"
    
    return f"cache:{key_string}"


def _extract_tenant_id(args: tuple, kwargs: dict) -> Optional[str]:
    """Extract tenant_id from function arguments."""
    # Try kwargs first
    if "tenant_id" in kwargs:
        return kwargs["tenant_id"]
    
    # Common pattern: tenant_id is first argument
    if args and isinstance(args[0], str) and len(args[0]) == 36:  # UUID length
        return args[0]
    
    return None
