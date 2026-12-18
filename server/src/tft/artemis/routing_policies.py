# Copyright Contributors to the Testing Farm project.
# SPDX-License-Identifier: Apache-2.0

import contextlib
import contextvars
import dataclasses
import datetime
import functools
from collections.abc import Callable, Generator
from typing import Any, Optional, Protocol, cast

import gluetool.log
import gluetool.utils
import sqlalchemy
from gluetool.log import log_table
from gluetool.result import Error, Ok, Result
from returns.pipeline import is_successful
from returns.result import Failure as _Error, Result as _Result, Success as _Ok
from typing_extensions import TypedDict

from . import Failure, Sentry, SerializableContainer, TracingOp, partition
from .db import GuestRequest, Transaction
from .drivers import CanAcquire, PoolCapabilities, PoolDriver, PoolLogger, Tags
from .knobs import Knob
from .metrics import PoolMetrics
from .pool_health import PoolHealth, PoolHealthState


@dataclasses.dataclass(repr=False)
class PoolPolicyRuling:
    """
    Container for reporting policy result for a given pool.
    """

    pool: PoolDriver[Any, Any]
    allowed: bool

    note: Optional[str] = None

    details: list[Any] = dataclasses.field(default_factory=list[Any])

    def __repr__(self) -> str:
        return f'<PoolPolicyRuling: pool={self.pool.poolname} allowed={self.allowed} note={self.note}>'


@dataclasses.dataclass(repr=False)
class PolicyRuling:
    """
    Container for reporting policy result.
    """

    #: Policy rulings
    pools: list[PoolPolicyRuling] = dataclasses.field(default_factory=list)

    #: If set, routing should cancel the guest request.
    cancel: bool = False

    @classmethod
    def from_pools(
        cls,
        pools: list[PoolDriver[Any, Any]],
        predicate: Optional[Callable[[PoolDriver[Any, Any]], PoolPolicyRuling]] = None,
    ) -> 'PolicyRuling':
        if predicate is None:
            predicate = lambda pool: PoolPolicyRuling(pool=pool, allowed=True)  # noqa: E731

        return PolicyRuling(pools=[predicate(pool) for pool in pools])

    @property
    def allowed_rulings(self) -> list[PoolPolicyRuling]:
        return [pool_ruling for pool_ruling in self.pools if pool_ruling.allowed]

    @property
    def allowed_pools(self) -> list[PoolDriver[Any, Any]]:
        return [pool_ruling.pool for pool_ruling in self.allowed_rulings]

    @property
    def allows_pools(self) -> bool:
        return any(pool_ruling.allowed for pool_ruling in self.pools)

    def __repr__(self) -> str:
        return ' '.join(
            [
                '<PolicyRuling:',
                f'allowed_pools={gluetool.log.format_dict([pool.poolname for pool in self.allowed_pools])}',
                f'cancel={self.cancel}',
                '>',
            ]
        )


PolicyReturnType = Result[PolicyRuling, Failure]
PolicyType = Callable[
    [gluetool.log.ContextAdapter, sqlalchemy.orm.session.Session, list[PoolDriver[Any, Any]], GuestRequest],
    PolicyReturnType,
]


class SerializedPoolRulingHistoryItemType(TypedDict):
    poolname: str
    note: Optional[str]
    details: list[Any]


SerializedRulingHistoryItemType = TypedDict(
    'SerializedRulingHistoryItemType',
    {
        'policyname': str,
        'allowed-pools': list[SerializedPoolRulingHistoryItemType],
        'disallowed-pools': list[SerializedPoolRulingHistoryItemType],
        'cancel': bool,
        'failure': Optional[dict[str, Any]],
    },
)


@dataclasses.dataclass
class RulingHistoryItem(SerializableContainer):
    policyname: str
    ruling: Optional[PolicyRuling] = None
    failure: Optional[Failure] = None

    def serialize(self) -> SerializedRulingHistoryItemType:  # type: ignore[override]
        serialized: SerializedRulingHistoryItemType = {
            'policyname': self.policyname,
            'allowed-pools': [],
            'disallowed-pools': [],
            'cancel': False,
            'failure': None,
        }

        if self.ruling is not None:
            for pool_ruling in self.ruling.pools:
                if pool_ruling.allowed is True:
                    serialized['allowed-pools'].append(
                        {
                            'poolname': pool_ruling.pool.poolname,
                            'note': pool_ruling.note,
                            'details': pool_ruling.details,
                        }
                    )

                else:
                    serialized['disallowed-pools'].append(
                        {
                            'poolname': pool_ruling.pool.poolname,
                            'note': pool_ruling.note,
                            'details': pool_ruling.details,
                        }
                    )

            serialized['cancel'] = self.ruling.cancel

        if self.failure is not None:
            serialized['failure'] = self.failure.get_event_details()

        return serialized

    @classmethod
    def unserialize(cls, serialized: SerializedRulingHistoryItemType) -> 'RulingHistoryItem':  # type: ignore[override]
        raise NotImplementedError


class PolicyWrapperType(Protocol):
    policy_name: str


KNOB_ROUTE_REQUEST_MAX_TIME: Knob[int] = Knob(
    'route.request.max-time',
    "A time, in seconds, after which a guest request is cancelled if provisioning haven't succeeded.",
    has_db=True,
    envvar='ARTEMIS_ROUTE_REQUEST_MAX_TIME',
    cast_from_str=int,
    default=6 * 3600,
)

KNOB_ROUTE_POOL_FORGIVING_TIME: Knob[int] = Knob(
    'route.pool.forgiving-time',
    """
    A time, in seconds, after which a pool error during a guest provisioning is ignored and pool becomes eligible
    for said guest request again.
    """,
    has_db=True,
    envvar='ARTEMIS_ROUTE_POOL_FORGIVING_TIME',
    cast_from_str=int,
    default=10 * 60,
)

KNOB_ROUTE_POOL_RESOURCE_THRESHOLD: Knob[float] = Knob(
    'route.pool.resource-threshold',
    'A percentage part of pool resource that, when reached, marks pool as depleted and not eligible for provisioning.',
    has_db=True,
    envvar='ARTEMIS_ROUTE_POOL_RESOURCE_THRESHOLD',
    cast_from_str=float,
    default=90.0,
)

KNOB_ROUTE_POOL_ENABLED: Knob[bool] = Knob(
    'route.pool.enabled',
    'If unset for a pool, the given pool is ignored by the routing.',
    has_db=True,
    per_entity=True,
    envvar='ARTEMIS_ROUTE_POOL_ENABLED',
    cast_from_str=gluetool.utils.normalize_bool_option,
    default=True,
)

KNOB_ONE_SHOT_ONLY_LABEL: Knob[str] = Knob(
    'route.policies.one-shot-only.label',
    """
    Guest requests with this label in user data would be canceled by the ``one-shot-only`` policy when their first
    provisioning attempt fails.
    """,
    has_db=False,
    envvar='ARTEMIS_ROUTE_POLICIES_ONE_SHOT_ONLY_LABEL',
    cast_from_str=str,
    default='ArtemisOneShotOnly',
)

KNOB_USE_SPOT_LABEL: Knob[str] = Knob(
    'route.policies.use-spot.label',
    """
    Guest requests with this label in user data set to ``true`` would use spot instances, with ``false`` they would
    avoid them.
    """,
    has_db=False,
    envvar='ARTEMIS_ROUTE_POLICIES_USE_SPOT_LABEL',
    cast_from_str=str,
    default='ArtemisUseSpot',
)

KNOB_CAN_ACQUIRE_CANCEL_EARLY: Knob[bool] = Knob(
    'route.policies.can-acquire.cancel-early',
    """
    If set, the ``can-acquire`` policy will cancel the request if no pool can acquire for it,
    and all provide irrecoverable reasons.
    """,
    has_db=False,
    envvar='ARTEMIS_ROUTE_POLICIES_CAN_ACQUIRE_CANCEL_EARLY',
    cast_from_str=gluetool.utils.normalize_bool_option,
    default=False,
)


class PolicyLogger(gluetool.log.ContextAdapter):
    def __init__(self, logger: gluetool.log.ContextAdapter, policy_name: str) -> None:
        super().__init__(logger, {'ctx_policy_name': (50, policy_name)})

    @property
    def policyname(self) -> str:
        return cast(str, self._contexts['policy_name'][1])


def policy_boilerplate(fn: PolicyType) -> PolicyType:
    """
    Wraps a given policy function with a common code that provides unified logging and error handling.
    """

    policy_name = fn.__name__.lower().replace('policy_', '').replace('_', '-')

    knob_enabled: Knob[bool] = Knob(
        f'route.policy.{policy_name}.enabled',
        'If disabled, routing policy is not applied when routing a guest request.',
        has_db=True,
        default=True,
        cast_from_str=gluetool.utils.normalize_bool_option,
    )

    @functools.wraps(fn)
    def wrapper(
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        pools: list[PoolDriver[Any, Any]],
        guest_request: GuestRequest,
    ) -> PolicyReturnType:
        try:
            policy_logger = PolicyLogger(logger, policy_name)

            r_enabled = knob_enabled.get_value(session=session)

            if r_enabled.is_error:
                return Error(Failure.from_failure('failed to test policy enablement', r_enabled.unwrap_error()))

            if r_enabled.unwrap() is not True:
                policy_logger.debug('policy disabled, skipping')

                return Ok(PolicyRuling.from_pools(pools))

            r = fn(policy_logger, session, pools, guest_request)

            if r.is_error:
                return r

            policy_logger.debug(f'ruling: {r.unwrap()}')

        except Exception as exc:
            return Error(Failure.from_exc('routing policy crashed', exc, routing_policy=policy_name))

        else:
            return r

    cast(PolicyWrapperType, wrapper).policy_name = policy_name

    return wrapper


def collect_pool_capabilities(
    pools: list[PoolDriver[Any, Any]],
) -> _Result[list[tuple[PoolDriver[Any, Any], PoolCapabilities]], Failure]:
    """
    Collect capabilities of given pools. Since pool's :py:meth:`PoolDriver.capabilities` can return a failure,
    we use this helper to simplify writing of policies by gathering capabilities, or returns the failure capturing
    the fact we failed to get capabilities of one or more pools.

    :param pools: list of pools to inspect.
    :return: List of two item tuples, pool and its capabilities.
    """

    oks, errors = partition(
        lambda result_pair: is_successful(result_pair[1]), ((pool, pool.capabilities()) for pool in pools)
    )

    first_error_pair = next(iter(errors), None)

    if first_error_pair:
        return _Error(Failure.from_failure('failed to get pool capabilities', first_error_pair[1].failure()))

    return _Ok([(pool, r.unwrap()) for pool, r in oks])


def collect_pool_can_acquire(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pools: list[PoolDriver[Any, Any]],
    guest_request: GuestRequest,
) -> Result[list[tuple[PoolDriver[Any, Any], CanAcquire]], Failure]:
    can_acquire: list[tuple[PoolDriver[Any, Any], CanAcquire]] = []

    for pool in pools:
        with Sentry.start_span(TracingOp.FUNCTION, description='PoolDriver.can_acquire') as tracing_span:
            tracing_span.set_tag('poolname', pool.poolname)

            r_answer = pool.can_acquire(PoolLogger(logger, pool.poolname), session, guest_request)

        if r_answer.is_error:
            return Error(
                Failure.from_failure(
                    'failed to get pool can-acquire answer',
                    r_answer.unwrap_error(),
                    poolname=pool.poolname,
                )
            )

        can_acquire.append((pool, r_answer.unwrap()))

    return Ok(can_acquire)


#: Routing-run-scoped snapshot of pool metrics, keyed on pool name.
#:
#: Established by :py:func:`run_routing_policies` for the duration of a single routing attempt, and consulted
#: by :py:func:`collect_pool_metrics`. ``None`` means "no routing attempt in progress", in which case metrics
#: are collected without caching.
_POOL_METRICS_SNAPSHOT: contextvars.ContextVar[Optional[dict[str, PoolMetrics]]] = contextvars.ContextVar(
    'POOL_METRICS_SNAPSHOT', default=None
)


@contextlib.contextmanager
def pool_metrics_snapshot() -> Generator[None, None, None]:
    """
    Let all :py:func:`collect_pool_metrics` calls made in this block share a single snapshot of pool metrics.

    Each pool is synchronized at most once; policies running later in the chain reuse the containers collected
    by the first policy that asked for them.

    .. note::

       Containers handed out by the snapshot are shared between policies, and policies must treat them
       as read-only.
    """

    token = _POOL_METRICS_SNAPSHOT.set({})

    try:
        yield

    finally:
        _POOL_METRICS_SNAPSHOT.reset(token)


def collect_pool_metrics(
    pools: list[PoolDriver[Any, Any]],
) -> Result[list[tuple[PoolDriver[Any, Any], PoolMetrics]], Failure]:
    snapshot = _POOL_METRICS_SNAPSHOT.get()

    # Called outside of a routing attempt: use a throw-away snapshot, to keep a single code path.
    if snapshot is None:
        snapshot = {}

    pool_metrics: list[tuple[PoolDriver[Any, Any], PoolMetrics]] = []

    for pool in pools:
        metrics = snapshot.get(pool.poolname)

        if metrics is None:
            metrics = PoolMetrics(pool.poolname)
            metrics.sync()

            snapshot[pool.poolname] = metrics

        pool_metrics.append((pool, metrics))

    return Ok(pool_metrics)


def collect_pool_tags(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pools: list[PoolDriver[Any, Any]],
) -> Result[dict[str, Tags], Failure]:
    r_answers = [(pool, pool.get_pool_tags(logger, session)) for pool in pools]

    errors = [(p, r) for p, r in r_answers if r.is_error]

    if errors:
        pool, result = errors[0]

        return Error(
            Failure.from_failure(
                'failed to get pool tags',
                result.unwrap_error(),
                poolname=pool.poolname,
            )
        )

    return Ok({pool.poolname: r_tags.unwrap() for pool, r_tags in r_answers})


def create_preferrence_filter_by_driver_class(
    policy_name: str, *preferred_drivers: type[PoolDriver[Any, Any]]
) -> PolicyType:
    # `policy_boilerplate` does some things that depend on its knowledge of the policy name. That name
    # is deduced from the policy function name, but this helper will generate policy functions with the
    # very same name, `policy`, every time for all inputs. We have to patch the `policy.__name__` with
    # the given `policy_name`, and therefore the decorator is applied *after* that patch.

    def policy(
        logger: gluetool.log.ContextAdapter,
        session: sqlalchemy.orm.session.Session,
        pools: list[PoolDriver[Any, Any]],
        guest_request: GuestRequest,
    ) -> PolicyReturnType:
        preferred_pools: list[PoolDriver[Any, Any]] = [pool for pool in pools if isinstance(pool, preferred_drivers)]

        if not preferred_pools:
            return Ok(PolicyRuling.from_pools(pools))

        return Ok(
            PolicyRuling.from_pools(
                pools, lambda pool: PoolPolicyRuling(pool=pool, allowed=bool(pool in preferred_pools))
            )
        )

    policy.__name__ = policy_name

    return policy_boilerplate(policy)


@policy_boilerplate
def policy_pool_enabled(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pools: list[PoolDriver[Any, Any]],
    guest_request: GuestRequest,
) -> PolicyReturnType:
    """
    Allow only enabled pools, filter out disabled ones.
    """

    allowed_pools = []

    for pool in pools:
        r_enabled = KNOB_ROUTE_POOL_ENABLED.get_value(entityname=pool.poolname, session=session)

        if r_enabled.is_error:
            return Error(r_enabled.unwrap_error())

        if r_enabled.unwrap():
            allowed_pools.append(pool)

    return Ok(
        PolicyRuling.from_pools(pools, lambda pool: PoolPolicyRuling(pool=pool, allowed=bool(pool in allowed_pools)))
    )


@policy_boilerplate
def policy_match_pool_name(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pools: list[PoolDriver[Any, Any]],
    guest_request: GuestRequest,
) -> PolicyReturnType:
    """
    If guest request requires a specific pool by its name, disallow any other pools.
    """

    if guest_request.environment.pool:
        return Ok(
            PolicyRuling.from_pools(
                pools,
                lambda pool: PoolPolicyRuling(pool=pool, allowed=bool(pool.poolname == guest_request.environment.pool)),
            )
        )

    return Ok(PolicyRuling.from_pools(pools))


@policy_boilerplate
def policy_supports_architecture(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pools: list[PoolDriver[Any, Any]],
    guest_request: GuestRequest,
) -> PolicyReturnType:
    """
    Disallow pools that don't support requested architecture.
    """

    r_capabilities = collect_pool_capabilities(pools)

    if not is_successful(r_capabilities):
        return Error(r_capabilities.failure())

    pool_capabilities = r_capabilities.unwrap()

    return Ok(
        PolicyRuling(
            pools=[
                PoolPolicyRuling(pool=pool, allowed=capabilities.supports_arch(guest_request.environment.hw.arch))
                for pool, capabilities in pool_capabilities
            ]
        )
    )


@policy_boilerplate
def policy_supports_guest_logs(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pools: list[PoolDriver[Any, Any]],
    guest_request: GuestRequest,
) -> PolicyReturnType:
    """
    If guest request requires specific log_types to be available, disallow all pools that lack this capability.
    """

    if not guest_request.log_types:
        return Ok(PolicyRuling.from_pools(pools))

    r_capabilities = collect_pool_capabilities(pools)

    if not is_successful(r_capabilities):
        return Error(r_capabilities.failure())

    pool_capabilities = r_capabilities.unwrap()

    return Ok(
        PolicyRuling(
            pools=[
                PoolPolicyRuling(
                    pool=pool,
                    allowed=all(capabilities.supports_guest_log(log[0], log[1]) for log in guest_request.log_types),
                )
                for pool, capabilities in pool_capabilities
            ]
        )
    )


def _prefer_spot_or_dedicated_instances(
    pools: list[PoolDriver[Any, Any]], guest_request: GuestRequest, *, supports_spot_instances: bool
) -> PolicyReturnType:
    # If request does insist on using spot or non-spot instance, we should not mess with its request by
    # possibly removing the group it requests. For such environments, do nothing and let other policies
    # apply their magic.
    if KNOB_USE_SPOT_LABEL.value in guest_request.user_data and not guest_request.user_data[KNOB_USE_SPOT_LABEL.value]:
        return Ok(PolicyRuling.from_pools(pools))

    r_capabilities = collect_pool_capabilities(pools)

    if not is_successful(r_capabilities):
        return Error(r_capabilities.failure())

    preferred_pools = [
        pool
        for pool, capabilities in r_capabilities.unwrap()
        if capabilities.supports_spot_instances is supports_spot_instances
    ]

    if not preferred_pools:
        return Ok(PolicyRuling.from_pools(pools))

    return Ok(
        PolicyRuling.from_pools(pools, lambda pool: PoolPolicyRuling(pool=pool, allowed=bool(pool in preferred_pools)))
    )


@policy_boilerplate
def policy_prefer_spot_instances(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pools: list[PoolDriver[Any, Any]],
    guest_request: GuestRequest,
) -> PolicyReturnType:
    """
    Prefer pools capable of using spot instances to satisfy the request. If there are no such pools,
    all given pools are returned - *prefer*, not *allow only*.
    """
    return _prefer_spot_or_dedicated_instances(pools, guest_request, supports_spot_instances=True)


@policy_boilerplate
def policy_prefer_dedicated_instances(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pools: list[PoolDriver[Any, Any]],
    guest_request: GuestRequest,
) -> PolicyReturnType:
    """
    Prefer pools capable of using dedicated instances to satisfy the request. If there are no such pools,
    all given pools are returned - *prefer*, not *allow only*.
    """
    return _prefer_spot_or_dedicated_instances(pools, guest_request, supports_spot_instances=False)


@policy_boilerplate
def policy_use_spot_instances(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pools: list[PoolDriver[Any, Any]],
    guest_request: GuestRequest,
) -> PolicyReturnType:
    """
    Use or ignore pools based on the user data tag set by the ``KNOB_ONE_SHOT_ONLY_LABEL`` value.

    * if set to ``True``, allow only spot instance pools
    * if set to ``False``, allow only dedicated (non-spot) instance pools
    * if not set, do nothing
    """
    if KNOB_USE_SPOT_LABEL.value not in guest_request.user_data:
        return Ok(PolicyRuling.from_pools(pools))

    r_capabilities = collect_pool_capabilities(pools)

    if not is_successful(r_capabilities):
        return Error(r_capabilities.failure())

    artemis_use_spot = gluetool.utils.normalize_bool_option(
        guest_request.user_data.get(KNOB_USE_SPOT_LABEL.value, 'false') or 'false'
    )

    preferred_pools = [
        pool
        for pool, capabilities in r_capabilities.unwrap()
        if capabilities.supports_spot_instances is artemis_use_spot
    ]

    return Ok(
        PolicyRuling.from_pools(pools, lambda pool: PoolPolicyRuling(pool=pool, allowed=bool(pool in preferred_pools)))
    )


@policy_boilerplate
def policy_least_crowded(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pools: list[PoolDriver[Any, Any]],
    guest_request: GuestRequest,
) -> PolicyReturnType:
    """
    Pick the least crowded pools, i.e. pools with the lowest absolute usage.
    """

    if len(pools) <= 1:
        return Ok(PolicyRuling.from_pools(pools))

    r_pool_metrics = collect_pool_metrics(pools)

    if r_pool_metrics.is_error:
        return Error(r_pool_metrics.unwrap_error())

    pool_metrics = r_pool_metrics.unwrap()

    min_usage = min(metrics.current_guest_request_count for _, metrics in pool_metrics)

    return Ok(
        PolicyRuling(
            pools=[
                PoolPolicyRuling(pool=pool, allowed=bool(metrics.current_guest_request_count == min_usage))
                for pool, metrics in pool_metrics
            ]
        )
    )


@policy_boilerplate
def policy_most_free_addresses(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pools: list[PoolDriver[Any, Any]],
    guest_request: GuestRequest,
) -> PolicyReturnType:
    """
    Pick a pool with most free network addresses.
    """

    if len(pools) <= 1:
        return Ok(PolicyRuling.from_pools(pools))

    r_pool_metrics = collect_pool_metrics(pools)

    if r_pool_metrics.is_error:
        return Error(r_pool_metrics.unwrap_error())

    pool_metrics = r_pool_metrics.unwrap()

    # Hold usage report - pools and resources that were checked, and the outcome of the check.
    usage_report: list[list[str]] = []

    def pool_to_free_addresses(pool: PoolDriver[Any, Any], metrics: PoolMetrics) -> int:
        free_addresses = 0

        for network_name, network_limit in metrics.resources.limits.networks.items():
            network_usage = metrics.resources.usage.networks.get(network_name)

            # Networks that don't report any usage are treated as having enough resources - again, pool does not care
            # about this network enough to provide data.
            if network_usage is None or network_usage.addresses is None or network_limit.addresses is None:
                network_free_addresses = 0

            else:
                network_free_addresses = network_limit.addresses - network_usage.addresses

            free_addresses += network_free_addresses

            usage_report.append(
                [
                    pool.poolname,
                    'network.addresses',
                    str(network_limit.addresses) if network_limit else '',
                    str(network_usage.addresses) if network_usage else '',
                    str(network_free_addresses),
                ]
            )

        return free_addresses

    # Find out how many addresses each pool has...
    pool_addresses = {pool: pool_to_free_addresses(pool, metrics) for pool, metrics in pool_metrics}

    # ... so we could get the biggest amount...
    max_addresses = max(pool_addresses.values())

    log_table(
        logger.info,
        'pool addresses',
        [['Pool', 'Metric', 'Limit', 'Usage', 'Free'], *usage_report],
        headers='firstrow',
        tablefmt='psql',
    )

    # ... and allow all pools with this number of free addresses.
    return Ok(
        PolicyRuling(
            pools=[
                PoolPolicyRuling(pool=pool, allowed=bool(addresses == max_addresses))
                for pool, addresses in pool_addresses.items()
            ]
        )
    )


@policy_boilerplate
def policy_pool_health(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pools: list[PoolDriver[Any, Any]],
    guest_request: GuestRequest,
) -> PolicyReturnType:
    """
    Disallow pools whose health circuit breaker is open. The breaker trips when the pool reports too many
    failures within a given window - see :py:class:`tft.artemis.pool_health.PoolHealth` for the details -
    and this policy then keeps guest requests away from the pool until it recovers.
    """

    rulings: list[PoolPolicyRuling] = []

    for pool in pools:
        r_state = PoolHealth.get_state(pool.poolname)

        if r_state.is_error:
            # A broken circuit breaker must not make pools unroutable.
            r_state.unwrap_error().log(logger.warning, label='failed to resolve pool health state')

            rulings.append(PoolPolicyRuling(pool=pool, allowed=True, note='failed to resolve pool health state'))

            continue

        state = r_state.unwrap()

        if state is PoolHealthState.CLOSED:
            rulings.append(PoolPolicyRuling(pool=pool, allowed=True))

            continue

        if state is PoolHealthState.OPEN:
            rulings.append(PoolPolicyRuling(pool=pool, allowed=False, note='pool health circuit breaker is open'))

            continue

        # The breaker is half-open: allow a single guest request - the probe - to find out whether the pool
        # recovered, while all other requests keep being routed elsewhere. The probe is claimed only when
        # the guest request is dispatched to the pool, because later policies may still rule the pool out.
        r_probe = PoolHealth.get_probe(pool.poolname)

        if r_probe.is_error:
            r_probe.unwrap_error().log(logger.warning, label='failed to resolve pool health probe')

            rulings.append(PoolPolicyRuling(pool=pool, allowed=True, note='failed to resolve pool health probe'))

            continue

        probe = r_probe.unwrap()

        if probe is None or probe == guest_request.guestname:
            rulings.append(PoolPolicyRuling(pool=pool, allowed=True, note='pool health circuit breaker is half-open'))

            continue

        rulings.append(PoolPolicyRuling(pool=pool, allowed=False, note='waiting for the pool health probe outcome'))

    return Ok(PolicyRuling(pools=rulings))


@policy_boilerplate
def policy_one_attempt_forgiving(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pools: list[PoolDriver[Any, Any]],
    guest_request: GuestRequest,
) -> PolicyReturnType:
    """
    Disallow pools that failed to provision the given guest request already, but only if such a failure happened
    in the window of last N seconds - older failures have no effect. The length of this window is controlled by
    :py:data:`KNOB_ROUTE_POOL_FORGIVING_TIME`.
    """

    r_time = KNOB_ROUTE_POOL_FORGIVING_TIME.get_value(session=session)

    if r_time.is_error:
        return Error(r_time.unwrap_error())

    threshold = datetime.datetime.utcnow() - datetime.timedelta(seconds=r_time.unwrap())

    # Let the database apply the forgiving window: older events are of no interest to us, and each one of them
    # carries a complete serialized failure in its details.
    r_events = guest_request.fetch_events(session, eventname='error', since=threshold)

    if r_events.is_error:
        return Error(r_events.unwrap_error())

    events = r_events.unwrap()

    error_pools = [
        event.details['failure'].get('poolname') for event in events if event.details and event.details.get('failure')
    ]

    return Ok(
        PolicyRuling.from_pools(
            pools, lambda pool: PoolPolicyRuling(pool=pool, allowed=bool(pool.poolname not in error_pools))
        )
    )


@policy_boilerplate
def policy_timeout_reached(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pools: list[PoolDriver[Any, Any]],
    guest_request: GuestRequest,
) -> PolicyReturnType:
    """
    Cancel the guest request if it reached a certain age. The threshold is controlled by
    :py:data:`KNOB_ROUTE_REQUEST_MAX_TIME`.
    """

    r_time = KNOB_ROUTE_REQUEST_MAX_TIME.get_value(session=session)

    if r_time.is_error:
        return Error(r_time.unwrap_error())

    validity = guest_request.ctime + datetime.timedelta(seconds=r_time.unwrap())

    logger.info(f'guest request created {guest_request.ctime}, valid until {validity}')

    if datetime.datetime.utcnow() > validity:
        return Ok(PolicyRuling(cancel=True))

    return Ok(PolicyRuling.from_pools(pools))


@policy_boilerplate
def policy_enough_resources(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pools: list[PoolDriver[Any, Any]],
    guest_request: GuestRequest,
) -> PolicyReturnType:
    """
    Disallow pools that reached their resource usage quota. The usage threshold is controlled by
    :py:data:`KNOB_ROUTE_POOL_RESOURCE_THRESHOLD`.
    """

    if len(pools) <= 1:
        return Ok(PolicyRuling.from_pools(pools))

    r_pool_metrics = collect_pool_metrics(pools)

    if r_pool_metrics.is_error:
        return Error(r_pool_metrics.unwrap_error())

    pool_metrics = r_pool_metrics.unwrap()

    r_threshold = KNOB_ROUTE_POOL_RESOURCE_THRESHOLD.get_value(session=session)

    if r_threshold.is_error:
        return Error(r_threshold.unwrap_error())

    threshold = r_threshold.unwrap() / 100.0

    # Hold usage report - pools and resources that were checked, and the outcome of the check.
    usage_report: list[list[str]] = []

    def has_enough(pool: PoolDriver[Any, Any], metrics: PoolMetrics) -> bool:
        def is_enough(metric_name: str, limit: int, usage: int) -> bool:
            # Very crude trim. We could be smarter, but this should be enough to not hit the limit.
            usage_level = usage / limit
            answer = usage_level < threshold

            usage_report.append(
                [pool.poolname, metric_name, str(limit), str(usage), str(limit * threshold), str(answer)]
            )

            return answer

        resources_depletion = metrics.resources.get_depletion(is_enough)

        return not resources_depletion.is_depleted()

    # Here's the catch - we have to actually call `has_enough()` to get the report we want to log, can't squeeze
    # this into the final `return`.
    allowed_pools = [pool for pool, metrics in pool_metrics if has_enough(pool, metrics)]

    log_table(
        logger.info,
        'pool resources',
        [['Pool', 'Metric', 'Limit', 'Usage', 'Threshold', 'Enough?'], *usage_report],
        headers='firstrow',
        tablefmt='psql',
    )

    return Ok(
        PolicyRuling.from_pools(pools, lambda pool: PoolPolicyRuling(pool=pool, allowed=bool(pool in allowed_pools)))
    )


@policy_boilerplate
def policy_can_acquire(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pools: list[PoolDriver[Any, Any]],
    guest_request: GuestRequest,
) -> PolicyReturnType:
    """
    Disallow pools that are already know they cannot acquire the given environment.
    """

    r_answers = collect_pool_can_acquire(logger, session, pools, guest_request)

    if r_answers.is_error:
        return Error(r_answers.unwrap_error())

    answers = r_answers.unwrap()

    # If all pools reject the request, and all because of irrecoverable reasons, then we should cancel the request
    # early.
    cancel: bool = False

    if KNOB_CAN_ACQUIRE_CANCEL_EARLY.value is True and not any(answer.can_acquire for _, answer in answers):
        cancel = all((answer.reason is not None and answer.reason.recoverable is not True) for _, answer in answers)

    return Ok(
        PolicyRuling(
            pools=[
                PoolPolicyRuling(
                    pool=pool,
                    allowed=answer.can_acquire,
                    note=f'{answer.reason.message} ({"recoverable" if answer.reason.recoverable else "irrecoverable"})'
                    if answer.reason
                    else None,
                    details=answer.details,
                )
                for pool, answer in answers
            ],
            cancel=cancel,
        )
    )


@policy_boilerplate
def policy_use_only_when_addressed(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pools: list[PoolDriver[Any, Any]],
    guest_request: GuestRequest,
) -> PolicyReturnType:
    """
    Disallow pools that are marked as to be used only when requested by name.
    """

    if guest_request.environment.pool is not None:
        return Ok(PolicyRuling.from_pools(pools))

    return Ok(
        PolicyRuling.from_pools(
            pools, lambda pool: PoolPolicyRuling(pool=pool, allowed=not pool.use_only_when_addressed)
        )
    )


@policy_boilerplate
def policy_one_shot_only(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    pools: list[PoolDriver[Any, Any]],
    guest_request: GuestRequest,
) -> PolicyReturnType:
    """
    Do not try provisioning for the guest request more than once.
    """

    if not guest_request.user_data.get(KNOB_ONE_SHOT_ONLY_LABEL.value):
        return Ok(PolicyRuling.from_pools(pools))

    # Only the existence of an attempt matters here, and each attempt event carries a serialized flavor and image
    # in its details - count the events instead of loading them. Drivers built on top of `ResourceManager` log
    # `resource-acquisition-attempt`, the others log `acquisition-attempt` via `log_acquisition_attempt()`.
    for eventname in ('acquisition-attempt', 'resource-acquisition-attempt'):
        r_count = guest_request.count_events(session, eventname=eventname)

        if r_count.is_error:
            return Error(r_count.unwrap_error())

        if r_count.unwrap():
            return Ok(PolicyRuling(cancel=True))

    return Ok(PolicyRuling.from_pools(pools))


def run_routing_policies(
    logger: gluetool.log.ContextAdapter,
    session: sqlalchemy.orm.session.Session,
    transaction: Transaction,
    guest_request: GuestRequest,
    pools: list[PoolDriver[Any, Any]],
    policies: list[PolicyType],
) -> PolicyReturnType:
    """
    Run given list of policies on top of the given set of pools, and return the "ruling": what pools are allowed
    when it comes to provisioning the guest request.

    .. note::

       The answer may very well be "no pools are allowed". That **is** a valid result.

    :param logger: logger to use for logging.
    :param session: DB session to use for DB access.
    :param guest_request: guest request we wish to provision.
    :param pools: initial list of pools. With each policy processed, it's being reduced until the final list
        materializes.
    :param policies: list of policies to run. Policies are executed in the order they appear in this list.
    """

    # Avoiding circular imports (.metrics imports .tasks which imports .ruling_policies)
    from .metrics import RoutingMetrics

    # Collecting all policy rulings along the way.
    history: list[RulingHistoryItem] = []

    def _serialize_history() -> list[SerializedRulingHistoryItemType]:
        return [history_item.serialize() for history_item in history]

    # Just a tiny helper, to avoid repeating the parameters...
    def _log_history() -> None:
        guest_request.log_event(logger, transaction, 'routing-report', history=_serialize_history())

    # A container for pools and result, we slowly remove pools from this container to reflect
    # changes made by various policies. Eventually, this ruling is the one we return.
    final_ruling = PolicyRuling.from_pools(pools)

    # Policies interested in pool metrics share a single snapshot: each pool is synchronized at most once
    # per routing attempt, no matter how many policies ask for its metrics.
    with pool_metrics_snapshot():
        for policy in policies:
            with Sentry.start_span(TracingOp.FUNCTION, description='routing_policy') as tracing_span:
                policy_name = cast(PolicyWrapperType, policy).policy_name

                tracing_span.set_tag('policyname', policy_name)

                r = policy(logger, session, [pool_ruling.pool for pool_ruling in final_ruling.pools], guest_request)

                RoutingMetrics.inc_policy_called(policy_name)

                if r.is_error:
                    history.append(RulingHistoryItem(policyname=policy_name, failure=r.unwrap_error()))

                    return Error(
                        Failure.from_failure(
                            'failed to route guest request',
                            r.unwrap_error(),
                            environment=guest_request.environment,
                            history=_serialize_history(),
                        )
                    )

                current_policy_ruling = r.unwrap()

                history.append(RulingHistoryItem(policyname=policy_name, ruling=current_policy_ruling))

                if current_policy_ruling.cancel:
                    # Mark all input pools are excluded
                    for pool in final_ruling.pools:
                        RoutingMetrics.inc_pool_excluded(policy_name, pool.pool.poolname)

                    RoutingMetrics.inc_policy_canceled(policy_name)

                    final_ruling.pools = []
                    final_ruling.cancel = True

                    _log_history()

                    return Ok(final_ruling)

                # Store ruling metrics before we update ruling container with results from the policy.
                for pool_ruling in current_policy_ruling.pools:
                    if pool_ruling.allowed:
                        RoutingMetrics.inc_pool_allowed(policy_name, pool_ruling.pool.poolname)

                    else:
                        RoutingMetrics.inc_pool_excluded(policy_name, pool_ruling.pool.poolname)

                # Now we can update our container with up-to-date results.
                final_ruling.pools = [pool_ruling for pool_ruling in current_policy_ruling.pools if pool_ruling.allowed]

    _log_history()

    return Ok(final_ruling)
