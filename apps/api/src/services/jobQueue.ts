type JobTask = () => Promise<void>;

const queue: JobTask[] = [];
let running = false;

async function drain(): Promise<void> {
  if (running) return;
  running = true;
  try {
    while (queue.length > 0) {
      const next = queue.shift();
      if (next) await next();
    }
  } finally {
    running = false;
  }
}

export function enqueueJob(task: JobTask): void {
  queue.push(task);
  setImmediate(() => {
    void drain();
  });
}
