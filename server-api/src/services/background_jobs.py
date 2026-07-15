"""
Phase 4C: Background Job Processing
Redis-based task queue for long-running operations using RQ (Redis Queue).
"""
import json
from typing import Any, Optional, Dict, Callable
from datetime import datetime, timedelta
from rq import Queue, Worker, Retry, get_current_job
from rq.job import JobStatus
from redis import Redis
import logging

logger = logging.getLogger(__name__)


class BackgroundJobService:
    """Manage background jobs for long-running operations."""
    
    _queue = None
    _redis_conn = None
    
    @staticmethod
    def init_queue(redis_conn: Redis = None, queue_name: str = "avpcm"):
        """Initialize RQ job queue."""
        if redis_conn:
            BackgroundJobService._redis_conn = redis_conn
        else:
            BackgroundJobService._redis_conn = Redis(
                host="localhost", port=6379, decode_responses=True
            )
        
        BackgroundJobService._queue = Queue(
            queue_name,
            connection=BackgroundJobService._redis_conn,
            default_timeout=3600  # 1 hour timeout
        )
        logger.info(f"[Jobs] Background queue initialized: {queue_name}")
    
    @staticmethod
    def enqueue_task(func: Callable, *args, job_id: str = None, 
                    timeout: int = 3600, retry_count: int = 3) -> str:
        """
        Enqueue a background task.
        Returns job ID.
        """
        if not BackgroundJobService._queue:
            BackgroundJobService.init_queue()
        
        try:
            job = BackgroundJobService._queue.enqueue(
                func,
                args=args,
                job_id=job_id,
                timeout=timeout,
                retry=Retry(max=retry_count, interval=[60, 120, 300])  # Retry with backoff
            )
            logger.info(f"[Jobs] Task enqueued: {job.id} (func: {func.__name__})")
            return job.id
        except Exception as e:
            logger.error(f"[Jobs] Failed to enqueue task: {e}")
            raise
    
    @staticmethod
    def enqueue_scan_job(tenant_id: str, device_ids: list, scan_type: str, 
                        priority: int = 5) -> str:
        """Enqueue a vulnerability scan job."""
        from src.services.agent_service import scan_devices_background
        
        job_id = BackgroundJobService.enqueue_task(
            scan_devices_background,
            tenant_id,
            device_ids,
            scan_type,
            job_id=f"scan:{tenant_id}:{scan_type}:{datetime.utcnow().timestamp()}",
            timeout=7200
        )
        
        # Set priority (0=highest, 10=lowest)
        BackgroundJobService._queue.empty()  # Reorder by priority
        return job_id
    
    @staticmethod
    def enqueue_patch_job(tenant_id: str, device_ids: list, patch_ids: list,
                         priority: int = 7) -> str:
        """Enqueue a patch deployment job."""
        from src.services.agent_service import deploy_patches_background
        
        job_id = BackgroundJobService.enqueue_task(
            deploy_patches_background,
            tenant_id,
            device_ids,
            patch_ids,
            job_id=f"patch:{tenant_id}:{datetime.utcnow().timestamp()}",
            timeout=7200
        )
        return job_id
    
    @staticmethod
    def enqueue_compliance_check(tenant_id: str, device_ids: list, 
                                policy_id: str) -> str:
        """Enqueue a compliance check job."""
        from src.services.agent_service import run_compliance_check_background
        
        job_id = BackgroundJobService.enqueue_task(
            run_compliance_check_background,
            tenant_id,
            device_ids,
            policy_id,
            job_id=f"compliance:{tenant_id}:{policy_id}:{datetime.utcnow().timestamp()}",
            timeout=3600
        )
        return job_id
    
    @staticmethod
    def get_job_status(job_id: str) -> Dict[str, Any]:
        """Get job status and progress."""
        if not BackgroundJobService._queue:
            return {"status": "error", "message": "Queue not initialized"}
        
        try:
            job = BackgroundJobService._queue.fetch_job(job_id)
            if not job:
                return {"status": "not_found", "job_id": job_id}
            
            return {
                "job_id": job.id,
                "status": job.get_status(),
                "result": job.result if job.is_finished else None,
                "exc_info": job.exc_info if job.is_failed else None,
                "progress": job.meta.get("progress", 0) if job.meta else 0,
                "message": job.meta.get("message", "") if job.meta else "",
                "started_at": job.started_at.isoformat() if job.started_at else None,
                "ended_at": job.ended_at.isoformat() if job.ended_at else None,
            }
        except Exception as e:
            logger.error(f"[Jobs] Error fetching job status: {e}")
            return {"status": "error", "message": str(e)}
    
    @staticmethod
    def cancel_job(job_id: str) -> bool:
        """Cancel a job if it's pending or running."""
        if not BackgroundJobService._queue:
            return False
        
        try:
            job = BackgroundJobService._queue.fetch_job(job_id)
            if job and job.get_status() in [JobStatus.QUEUED, JobStatus.STARTED]:
                job.cancel()
                logger.info(f"[Jobs] Job cancelled: {job_id}")
                return True
            return False
        except Exception as e:
            logger.error(f"[Jobs] Failed to cancel job: {e}")
            return False
    
    @staticmethod
    def get_queue_stats() -> Dict[str, Any]:
        """Get job queue statistics."""
        if not BackgroundJobService._queue:
            return {"status": "unavailable"}
        
        try:
            return {
                "status": "active",
                "queue_name": BackgroundJobService._queue.name,
                "job_count": len(BackgroundJobService._queue),
                "jobs": {
                    "queued": len(BackgroundJobService._queue),
                    "started": len(BackgroundJobService._queue.started_job_registry),
                    "finished": len(BackgroundJobService._queue.finished_job_registry),
                    "failed": len(BackgroundJobService._queue.failed_job_registry),
                    "deferred": len(BackgroundJobService._queue.deferred_job_registry),
                }
            }
        except Exception as e:
            logger.error(f"[Jobs] Error fetching queue stats: {e}")
            return {"status": "error", "message": str(e)}
    
    @staticmethod
    def clear_queue() -> bool:
        """Clear all jobs from queue. DANGER: Use only for testing."""
        if not BackgroundJobService._queue:
            return False
        
        try:
            BackgroundJobService._queue.empty()
            logger.warning("[Jobs] Queue cleared (all jobs removed)")
            return True
        except Exception as e:
            logger.error(f"[Jobs] Failed to clear queue: {e}")
            return False


class JobProgressTracker:
    """Track job progress for long-running background tasks."""
    
    @staticmethod
    def update_progress(current: int, total: int, message: str = ""):
        """Update job progress (call from within background job)."""
        job = get_current_job()
        if job:
            job.meta = {
                "progress": int((current / total * 100)) if total > 0 else 0,
                "current": current,
                "total": total,
                "message": message,
                "timestamp": datetime.utcnow().isoformat()
            }
            job.save_meta()
    
    @staticmethod
    def set_status(status: str, details: Dict = None):
        """Set custom status for a job."""
        job = get_current_job()
        if job:
            job.meta = job.meta or {}
            job.meta["status"] = status
            if details:
                job.meta.update(details)
            job.save_meta()


class TaskScheduler:
    """Schedule recurring tasks (daily scans, weekly reports, etc.)."""
    
    _scheduled_tasks = {}
    
    @staticmethod
    def schedule_task(task_name: str, func: Callable, schedule: str, 
                     *args, **kwargs):
        """
        Schedule a recurring task.
        schedule: "daily@02:00", "weekly@monday@03:00", "hourly", etc.
        """
        # This is a simplified implementation. For production, use APScheduler or similar
        TaskScheduler._scheduled_tasks[task_name] = {
            "func": func,
            "schedule": schedule,
            "args": args,
            "kwargs": kwargs,
            "created_at": datetime.utcnow(),
        }
        logger.info(f"[Scheduler] Task scheduled: {task_name} ({schedule})")
    
    @staticmethod
    def get_scheduled_tasks() -> Dict[str, Any]:
        """Get all scheduled tasks."""
        return {
            name: {
                "schedule": task["schedule"],
                "created_at": task["created_at"].isoformat(),
            }
            for name, task in TaskScheduler._scheduled_tasks.items()
        }
    
    @staticmethod
    def cancel_scheduled_task(task_name: str) -> bool:
        """Cancel a scheduled task."""
        if task_name in TaskScheduler._scheduled_tasks:
            del TaskScheduler._scheduled_tasks[task_name]
            logger.info(f"[Scheduler] Task cancelled: {task_name}")
            return True
        return False
