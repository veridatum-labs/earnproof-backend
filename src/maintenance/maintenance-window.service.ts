export type DrainStatus = 'idle' | 'draining' | 'drained' | 'failed';

export interface MaintenanceWindow {
  id: string;
  startsAt: Date;
  endsAt: Date;
  affectedCapabilities: readonly string[];
  readOnly: boolean;
  drainStatus: DrainStatus;
  cancelledAt?: Date;
}

export class MaintenanceWindowService {
  private readonly windows = new Map<string, MaintenanceWindow>();

  scheduleWindow(window: Omit<MaintenanceWindow, 'drainStatus' | 'cancelledAt'>): MaintenanceWindow {
    if (window.endsAt.getTime() <= window.startsAt.getTime()) {
      throw new Error('Maintenance window end must be after start');
    }
    const record: MaintenanceWindow = {
      ...window,
      affectedCapabilities: [...window.affectedCapabilities],
      drainStatus: 'idle',
    };
    this.windows.set(record.id, record);
    return record;
  }

  setDrainStatus(id: string, status: DrainStatus): MaintenanceWindow {
    const win = this.windows.get(id);
    if (!win) {
      throw new Error(`Maintenance window "${id}" not found`);
    }
    win.drainStatus = status;
    return win;
  }

  cancelWindow(id: string, now: Date = new Date()): MaintenanceWindow {
    const win = this.windows.get(id);
    if (!win) {
      throw new Error(`Maintenance window "${id}" not found`);
    }
    win.cancelledAt = now;
    return win;
  }

  isReadyForMaintenance(id: string): boolean {
    const win = this.windows.get(id);
    if (!win || win.cancelledAt) return false;
    return win.drainStatus === 'drained';
  }

  isCapabilityAllowed(capability: string, isWrite: boolean, now: Date = new Date()): boolean {
    const ts = now.getTime();
    for (const win of this.windows.values()) {
      if (win.cancelledAt) continue;
      if (ts < win.startsAt.getTime() || ts >= win.endsAt.getTime()) continue;
      if (win.readOnly && isWrite) return false;
      if (win.affectedCapabilities.includes(capability)) return false;
    }
    return true;
  }
}
