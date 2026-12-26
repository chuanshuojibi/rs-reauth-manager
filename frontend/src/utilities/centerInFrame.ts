// A sandboxed plugin can be taller than the host viewport. The intersection
// includes clipping by the host even when its scroll events are inaccessible.
export function centerInFrame(content: HTMLElement) {
  const overlay = content.closest<HTMLElement>('[role="presentation"]')
  if (!overlay) return
  let timer: number | undefined
  const observer = new IntersectionObserver(([entry]) => {
    const { intersectionRect: visible, boundingClientRect: frame } = entry
    clearTimeout(timer)
    if (!visible.height || !visible.width || visible.height >= frame.height) {
      overlay.classList.remove('email-change-overlay')
      return
    }
    overlay.style.setProperty('--visible-top', visible.top - frame.top + 'px')
    overlay.style.setProperty('--visible-bottom', frame.bottom - visible.bottom + 'px')
    overlay.classList.add('email-change-overlay')
    // Scrolling a tall frame can leave the intersection ratio unchanged.
    timer = window.setTimeout(() => {
      observer.unobserve(overlay)
      observer.observe(overlay)
    }, 100)
  }, { threshold: [0, 1] })
  observer.observe(overlay)
  return () => {
    clearTimeout(timer)
    observer.disconnect()
    overlay.classList.remove('email-change-overlay')
    overlay.style.removeProperty('--visible-top')
    overlay.style.removeProperty('--visible-bottom')
  }
}
