---
name: react-hook-review
description: Review checklist for React hooks and effect dependencies.
---

# React hook review

Most hook bugs come from stale closures, missing cleanup and effects that model derived state instead of events.

## Workflow

1. Check every effect with subscriptions or timers returns a cleanup function.
2. Replace effects that compute derived state from props with render-time expressions.
3. Verify dependency arrays include values read inside the effect.
4. Keep custom hooks focused on one concern and test them with renderHook.

```tsx
export function useOnlineStatus() {
  const [online, setOnline] = useState(true);
  useEffect(() => {
    const update = () => setOnline(navigator.onLine);
    window.addEventListener("online", update);
    window.addEventListener("offline", update);
    return () => {
      window.removeEventListener("online", update);
      window.removeEventListener("offline", update);
    };
  }, []);
  return online;
}
```

## Notes

An effect that runs only to copy one state variable into another usually indicates state that should be lifted or derived.
