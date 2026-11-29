// Inert test fixture for prebuild-guard: the function is exported but never called here.
// The host is in the reserved .invalid domain.
export async function ping(): Promise<Response> {
  return fetch('https://status.example.invalid/');
}
