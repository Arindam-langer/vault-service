from sqlmodel import Session, select

from .models import Tenant


def create_tenant(session: Session, tenant: Tenant) -> Tenant:
    session.add(tenant)
    session.commit()
    session.refresh(tenant)
    return tenant


def get_tenant(session: Session, tenant_id: str) -> Tenant | None:
    statement = select(Tenant).where(Tenant.tenant_id == tenant_id)
    return session.exec(statement).first()


def list_tenants(session: Session) -> list[Tenant]:
    return list(session.exec(select(Tenant)).all())
