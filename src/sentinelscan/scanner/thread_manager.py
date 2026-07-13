"""Thread management module for SentinelScan.

Provides a robust generic thread manager to execute scanning tasks concurrently
using a ThreadPoolExecutor.
"""

import logging
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

logger = logging.getLogger(__name__)


class ThreadManager:
    """Manages concurrent execution of tasks using ThreadPoolExecutor."""

    def __init__(self, max_workers: int = 10):
        """Initializes the ThreadManager.

        Args:
            max_workers: The maximum number of concurrent threads to use.
        """
        self.max_workers = int(max_workers)
        self.max_workers = max(self.max_workers, 1)

    def execute_tasks(
        self,
        target_func: Callable[..., Any],
        items: Iterable[Any],
        sort_key: str = "port",
        progress_callback: Callable[..., Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Executes a target function concurrently across a collection of items.

        Args:
            target_func: The function to execute for each item.
            items: An iterable of inputs (e.g., port numbers) to pass to the function.
            sort_key: The dictionary key to sort the final results by.
            progress_callback: Optional callback function triggered after each task completes.

        Returns:
            list: A list of collected results, ordered by the sort_key if present.
        """
        results: list[dict[str, Any]] = []

        if not items:
            return results

        try:
            with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                future_to_item = {executor.submit(target_func, item): item for item in items}

                try:
                    for future in as_completed(future_to_item):
                        item = future_to_item[future]
                        try:
                            result = future.result()
                            if result is not None:
                                results.append(result)
                        except Exception as e:
                            logger.error("Exception occurred while processing item %s: %s", item, e)
                            results.append(
                                {sort_key: item, "state": "error", "error_message": str(e)}
                            )

                        if progress_callback:
                            progress_callback(item)
                except KeyboardInterrupt:
                    logger.warning(
                        "KeyboardInterrupt received, cancelling pending tasks and shutting down..."
                    )
                    for fut in future_to_item:
                        fut.cancel()
                    executor.shutdown(wait=False, cancel_futures=True)
                    raise
        except KeyboardInterrupt:
            raise
        except Exception as e:
            logger.error("Critical error in thread pool execution: %s", e)

        try:
            results = sorted(
                results, key=lambda x: x.get(sort_key, 0) if isinstance(x, dict) else 0
            )
        except Exception as e:
            logger.debug("Could not sort results by key '%s': %s", sort_key, e)

        return results
