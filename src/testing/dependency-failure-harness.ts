export type DependencyTarget = 'postgres' | 'horizon' | 'soroban-rpc' | 'webhook';
export type FaultMode = 'latency' | 'truncation' | 'malformed' | 'disconnect';

export interface FaultScenario {
  target: DependencyTarget;
  mode: FaultMode;
  delayMs?: number;
  failCount?: number;
}

export class DependencyFailureHarness {
  private readonly activeFaults = new Map<DependencyTarget, FaultScenario>();
  private readonly invocations = new Map<DependencyTarget, number>();

  inject(scenario: FaultScenario): void {
    this.activeFaults.set(scenario.target, scenario);
    this.invocations.set(scenario.target, 0);
  }

  async execute<T>(target: DependencyTarget, fn: () => Promise<T>): Promise<T> {
    const scenario = this.activeFaults.get(target);
    if (!scenario) return fn();

    const count = (this.invocations.get(target) ?? 0) + 1;
    this.invocations.set(target, count);

    if (scenario.failCount !== undefined && count > scenario.failCount) {
      return fn();
    }

    if (scenario.mode === 'latency' && scenario.delayMs) {
      await new Promise((resolve) => setTimeout(resolve, scenario.delayMs));
      return fn();
    }
    if (scenario.mode === 'disconnect') {
      throw new Error(`[${target}] simulated disconnect`);
    }
    if (scenario.mode === 'malformed') {
      throw new Error(`[${target}] simulated malformed payload`);
    }
    throw new Error(`[${target}] simulated truncated response`);
  }

  cleanup(): void {
    this.activeFaults.clear();
    this.invocations.clear();
  }
}