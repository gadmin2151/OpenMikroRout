/** A view can cancel its own request without disabling the API deadline. */
export function requestSignal(path, responseType, signal) {
  // Continuous diagnostics are stopped by the operator or the stream owner.
  if (responseType === "stream" && signal) return signal;
  const deadline = AbortSignal.timeout(
    path === "apply" || path === "updates/check" ? 45000 : 20000,
  );
  return signal ? AbortSignal.any([signal, deadline]) : deadline;
}
