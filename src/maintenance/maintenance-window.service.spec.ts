import { MaintenanceWindowService } from './maintenance-window.service';

describe('MaintenanceWindowService', () => {
  const start = new Date('2026-01-01T02:00:00Z');
  const end = new Date('2026-01-01T04:00:00Z');

  it('enforces canonical clock boundaries, read-only policy, and capability gates', () => {
    const service = new MaintenanceWindowService();
    service.scheduleWindow({
      id: 'mw-1',
      startsAt: start,
      endsAt: end,
      affectedCapabilities: ['proof:submit'],
      readOnly: true,
    });

    expect(service.isCapabilityAllowed('proof:submit', true, start)).toBe(false);
    expect(service.isCapabilityAllowed('audit:read', false, start)).toBe(true);
    expect(service.isCapabilityAllowed('audit:write', true, start)).toBe(false);
    expect(service.isCapabilityAllowed('proof:submit', true, end)).toBe(true);
  });

  it('does not claim readiness on failed drains and supports cancellation', () => {
    const service = new MaintenanceWindowService();
    service.scheduleWindow({
      id: 'mw-2',
      startsAt: start,
      endsAt: end,
      affectedCapabilities: ['export:run'],
      readOnly: false,
    });

    service.setDrainStatus('mw-2', 'failed');
    expect(service.isReadyForMaintenance('mw-2')).toBe(false);

    service.setDrainStatus('mw-2', 'drained');
    expect(service.isReadyForMaintenance('mw-2')).toBe(true);

    service.cancelWindow('mw-2', start);
    expect(service.isReadyForMaintenance('mw-2')).toBe(false);
    expect(service.isCapabilityAllowed('export:run', true, start)).toBe(true);
  });
});
