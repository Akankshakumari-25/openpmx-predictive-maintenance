"""legacy baseline

Revision ID: 0001_legacy_baseline
Revises: 
Create Date: 2026-11-25 00:00:00.000000

Historical Source:
Derived directly from the original 6-table schema of data/openpmx.db and app/core/database.py
prior to Step 4B modifications:
- readings: stores sensor telemetry and calculated bearing health scores
- alerts: stores threshold alerts and acknowledgement logs
- downtime_events: stores downtime start, end, cause, and duration
- machines: original machine registry (initial 6-table schema prior to heartbeat tracking)
- users: user accounts and bcrypt password hashes with RBAC roles
- machine_notes: maintenance, inspection, and repair notes for machines
"""
from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision = '0001_legacy_baseline'
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. readings
    op.create_table(
        'readings',
        sa.Column('id', sa.Integer(), nullable=False, primary_key=True),
        sa.Column('machine_id', sa.String(), nullable=True),
        sa.Column('timestamp', sa.DateTime(), nullable=True),
        sa.Column('bearing1_rms', sa.Float(), nullable=True),
        sa.Column('bearing2_rms', sa.Float(), nullable=True),
        sa.Column('bearing3_rms', sa.Float(), nullable=True),
        sa.Column('bearing4_rms', sa.Float(), nullable=True),
        sa.Column('bearing1_health', sa.Float(), nullable=True),
        sa.Column('bearing2_health', sa.Float(), nullable=True),
        sa.Column('bearing3_health', sa.Float(), nullable=True),
        sa.Column('bearing4_health', sa.Float(), nullable=True),
        sa.Column('overall_health', sa.Float(), nullable=True),
        sa.Column('alert', sa.Boolean(), nullable=True),
        sa.Column('message', sa.String(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
    )
    op.create_index('ix_readings_id', 'readings', ['id'], unique=False)
    op.create_index('ix_readings_machine_id', 'readings', ['machine_id'], unique=False)

    # 2. alerts
    op.create_table(
        'alerts',
        sa.Column('id', sa.Integer(), nullable=False, primary_key=True),
        sa.Column('machine_id', sa.String(), nullable=True),
        sa.Column('timestamp', sa.DateTime(), nullable=True),
        sa.Column('overall_health', sa.Float(), nullable=True),
        sa.Column('message', sa.String(), nullable=True),
        sa.Column('bearing_affected', sa.String(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.Column('acknowledged', sa.Boolean(), nullable=True),
        sa.Column('acknowledged_by', sa.String(), nullable=True),
        sa.Column('acknowledged_at', sa.DateTime(), nullable=True),
        sa.Column('acknowledgement_note', sa.String(), nullable=True),
    )
    op.create_index('ix_alerts_id', 'alerts', ['id'], unique=False)
    op.create_index('ix_alerts_machine_id', 'alerts', ['machine_id'], unique=False)

    # 3. downtime_events
    op.create_table(
        'downtime_events',
        sa.Column('id', sa.Integer(), nullable=False, primary_key=True),
        sa.Column('machine_id', sa.String(), nullable=True),
        sa.Column('start_time', sa.DateTime(), nullable=True),
        sa.Column('end_time', sa.DateTime(), nullable=True),
        sa.Column('duration_minutes', sa.Float(), nullable=True),
        sa.Column('cause', sa.String(), nullable=True),
        sa.Column('health_at_start', sa.Float(), nullable=True),
        sa.Column('resolved', sa.Boolean(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
    )
    op.create_index('ix_downtime_events_id', 'downtime_events', ['id'], unique=False)
    op.create_index('ix_downtime_events_machine_id', 'downtime_events', ['machine_id'], unique=False)

    # 4. machines (Historical baseline: legacy 6-table schema)
    op.create_table(
        'machines',
        sa.Column('id', sa.Integer(), nullable=False, primary_key=True),
        sa.Column('machine_id', sa.String(), nullable=True),
        sa.Column('name', sa.String(), nullable=True),
        sa.Column('location', sa.String(), nullable=True),
        sa.Column('description', sa.String(), nullable=True),
        sa.Column('is_active', sa.Boolean(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.Column('last_seen', sa.DateTime(), nullable=True),
        sa.Column('overall_health', sa.Float(), nullable=True),
        sa.Column('status', sa.String(), nullable=True),
    )
    op.create_index('ix_machines_id', 'machines', ['id'], unique=False)
    op.create_index('ix_machines_machine_id', 'machines', ['machine_id'], unique=True)

    # 5. users
    op.create_table(
        'users',
        sa.Column('id', sa.Integer(), nullable=False, primary_key=True),
        sa.Column('username', sa.String(), nullable=True),
        sa.Column('email', sa.String(), nullable=True),
        sa.Column('hashed_password', sa.String(), nullable=True),
        sa.Column('role', sa.String(), nullable=True),
        sa.Column('is_active', sa.Boolean(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.Column('last_login', sa.DateTime(), nullable=True),
    )
    op.create_index('ix_users_id', 'users', ['id'], unique=False)
    op.create_index('ix_users_username', 'users', ['username'], unique=True)
    op.create_index('ix_users_email', 'users', ['email'], unique=True)

    # 6. machine_notes
    op.create_table(
        'machine_notes',
        sa.Column('id', sa.Integer(), nullable=False, primary_key=True),
        sa.Column('machine_id', sa.String(), nullable=True),
        sa.Column('note', sa.String(), nullable=True),
        sa.Column('author', sa.String(), nullable=True),
        sa.Column('category', sa.String(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
    )
    op.create_index('ix_machine_notes_id', 'machine_notes', ['id'], unique=False)
    op.create_index('ix_machine_notes_machine_id', 'machine_notes', ['machine_id'], unique=False)


def downgrade() -> None:
    op.drop_index('ix_machine_notes_machine_id', table_name='machine_notes')
    op.drop_index('ix_machine_notes_id', table_name='machine_notes')
    op.drop_table('machine_notes')

    op.drop_index('ix_users_email', table_name='users')
    op.drop_index('ix_users_username', table_name='users')
    op.drop_index('ix_users_id', table_name='users')
    op.drop_table('users')

    op.drop_index('ix_machines_machine_id', table_name='machines')
    op.drop_index('ix_machines_id', table_name='machines')
    op.drop_table('machines')

    op.drop_index('ix_downtime_events_machine_id', table_name='downtime_events')
    op.drop_index('ix_downtime_events_id', table_name='downtime_events')
    op.drop_table('downtime_events')

    op.drop_index('ix_alerts_machine_id', table_name='alerts')
    op.drop_index('ix_alerts_id', table_name='alerts')
    op.drop_table('alerts')

    op.drop_index('ix_readings_machine_id', table_name='readings')
    op.drop_index('ix_readings_id', table_name='readings')
    op.drop_table('readings')
