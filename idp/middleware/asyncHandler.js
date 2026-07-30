/**
 * Async Handler Wrapper
 * ----------------------
 * Wraps an async Express route handler so that any rejected promise
 * is forwarded to Express's next(err) instead of crashing the process.
 */

export const asyncHandler = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);
