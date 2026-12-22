"""In-process, in-transaction domain event handler registry.

The persisted event log (``publish_event``) is the source of truth for SSE
clients. Feature modules can additionally subscribe to domain events that need
to react atomically inside the caller's database transaction, such as a
playbook run failing when its approval expires. Keeping handlers registered
here lets producers stay decoupled from consumers and avoids cross-module
import cycles.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from sekira_core.events import EventType
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.events.record import EventRecord

DomainEventHandler = Callable[[AsyncSession, EventRecord], Awaitable[None]]

# Event type -> ordered handlers. Lists preserve registration order while the
# identity check makes repeated module imports/registration idempotent.
_HANDLERS: dict[EventType, list[DomainEventHandler]] = {}


def register_event_handler(event_type: EventType, handler: DomainEventHandler) -> None:
    """Register an async handler for one persisted domain event type."""

    handlers = _HANDLERS.setdefault(event_type, [])
    if handler not in handlers:
        handlers.append(handler)


def handlers_for(event_type: EventType) -> tuple[DomainEventHandler, ...]:
    """Return the handlers registered for ``event_type`` in registration order."""

    return tuple(_HANDLERS.get(event_type, ()))


async def dispatch_event_handlers(db: AsyncSession, record: EventRecord) -> None:
    """Run all in-transaction handlers for a freshly persisted event.

    Handlers share the producer's session so state changes remain atomic with
    the event row. Exceptions propagate to the caller and roll the transaction
    back, preventing half-applied side effects.
    """

    for handler in handlers_for(record.type):
        await handler(db, record)
