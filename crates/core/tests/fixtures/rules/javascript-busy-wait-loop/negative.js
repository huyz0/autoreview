async function waitFor(job, ms) {
  while (!job.done) {
    await new Promise((resolve) => setTimeout(resolve, ms));
  }
}

function drain(queue) {
  while (queue.next()) {}
}
