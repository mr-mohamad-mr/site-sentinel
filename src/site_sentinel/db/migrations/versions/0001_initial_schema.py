"""initial schema

Revision ID: 0001
Revises: 
Create Date: 2026-12-19 18:24:27.896691
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op


revision: str = '0001'
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Initial schema: tables are new and empty, so plain (non-concurrent) index builds are safe.
    op.create_table('projects',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('name', sa.String(length=120), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_projects')),
    sa.UniqueConstraint('name', name=op.f('uq_projects_name'))
    )
    op.create_table('targets',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('project_id', sa.Integer(), nullable=False),
    sa.Column('base_url', sa.String(length=2048), nullable=False),
    sa.Column('hostname', sa.String(length=253), nullable=False),
    sa.Column('verification_token', sa.String(length=128), nullable=False),
    sa.Column('verification_method', sa.Enum('dns_txt', 'well_known_file', 'local_dev', name='verification_method', native_enum=False, create_constraint=True, length=32), nullable=True),
    sa.Column('verified_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['project_id'], ['projects.id'], name=op.f('fk_targets_project_id_projects'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_targets')),
    sa.UniqueConstraint('project_id', 'base_url', name='uq_targets_project_base_url'),
    sa.UniqueConstraint('verification_token', name=op.f('uq_targets_verification_token'))
    )
    with op.batch_alter_table('targets', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_targets_hostname'), ['hostname'], unique=False)
        batch_op.create_index(batch_op.f('ix_targets_project_id'), ['project_id'], unique=False)

    op.create_table('scans',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('target_id', sa.Integer(), nullable=False),
    sa.Column('status', sa.Enum('queued', 'running', 'succeeded', 'failed', name='scan_status', native_enum=False, create_constraint=True, length=32), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('error', sa.Text(), nullable=True),
    sa.Column('check_errors', sa.JSON(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['target_id'], ['targets.id'], name=op.f('fk_scans_target_id_targets'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_scans'))
    )
    with op.batch_alter_table('scans', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_scans_status'), ['status'], unique=False)
        batch_op.create_index('ix_scans_target_id_created_at', ['target_id', 'created_at'], unique=False)

    op.create_table('findings',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('scan_id', sa.Integer(), nullable=False),
    sa.Column('check_id', sa.String(length=80), nullable=False),
    sa.Column('title', sa.String(length=300), nullable=False),
    sa.Column('severity', sa.Enum('info', 'low', 'medium', 'high', 'critical', name='severity', native_enum=False, create_constraint=True, length=32), nullable=False),
    sa.Column('category', sa.Enum('tls', 'headers', 'cookies', 'cors', 'disclosure', 'content', 'dns', 'configuration', name='category', native_enum=False, create_constraint=True, length=32), nullable=False),
    sa.Column('url', sa.String(length=2048), nullable=False),
    sa.Column('remediation', sa.Text(), nullable=False),
    sa.Column('cwe', sa.Integer(), nullable=True),
    sa.Column('owasp', sa.String(length=64), nullable=True),
    sa.Column('evidence', sa.JSON(), nullable=False),
    sa.CheckConstraint('cwe IS NULL OR cwe > 0', name=op.f('ck_findings_cwe_positive')),
    sa.ForeignKeyConstraint(['scan_id'], ['scans.id'], name=op.f('fk_findings_scan_id_scans'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_findings'))
    )
    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_findings_check_id'), ['check_id'], unique=False)
        batch_op.create_index('ix_findings_scan_id_severity', ['scan_id', 'severity'], unique=False)



def downgrade() -> None:
    # Initial schema: tables are new and empty, so plain (non-concurrent) index builds are safe.
    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.drop_index('ix_findings_scan_id_severity')
        batch_op.drop_index(batch_op.f('ix_findings_check_id'))

    op.drop_table('findings')
    with op.batch_alter_table('scans', schema=None) as batch_op:
        batch_op.drop_index('ix_scans_target_id_created_at')
        batch_op.drop_index(batch_op.f('ix_scans_status'))

    op.drop_table('scans')
    with op.batch_alter_table('targets', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_targets_project_id'))
        batch_op.drop_index(batch_op.f('ix_targets_hostname'))

    op.drop_table('targets')
    op.drop_table('projects')
