import { useEffect, useRef } from 'react';

export default function useRequestScope() {
  const controller = useRef(null);
  useEffect(() => () => controller.current?.abort(), []);
  return () => {
    if (!controller.current || controller.current.signal.aborted) controller.current = new AbortController();
    return controller.current.signal;
  };
}
