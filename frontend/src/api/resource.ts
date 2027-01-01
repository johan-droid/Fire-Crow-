/** Remote data stays distinct from empty, stale, and failed results. */
export type Resource<T> =
  | { status: 'loading' }
  | { status: 'ready'; data: T }
  | { status: 'error'; message: string; previous?: T };

export const loadingResource = <T,>(): Resource<T> => ({ status: 'loading' });

export const readyResource = <T,>(data: T): Resource<T> => ({ status: 'ready', data });

export function resourceData<T>(resource: Resource<T>): T | undefined {
  if (resource.status === 'ready') return resource.data;
  if (resource.status === 'error') return resource.previous;
  return undefined;
}

export function failedResource<T>(resource: Resource<T>, message: string): Resource<T> {
  const previous = resourceData(resource);
  return previous === undefined
    ? { status: 'error', message }
    : { status: 'error', message, previous };
}
