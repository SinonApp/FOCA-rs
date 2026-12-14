package app.sinon.focars.platform

/**
 * Decisions around the scan foreground service that need no Android types (JUnit `FgsLogicTest`):
 * one retry of a refused start, and when a service the system took away is started again.
 */
object FgsLogic {
  /** Delay before the single retry of a refused start (the app may just be moving to the front). */
  const val RETRY_DELAY_MS = 2_000L
  const val MAX_RETRIES = 1

  /** Whether a failed start attempt number [attempt] (0 = first) is tried again. */
  fun retry(attempt: Int): Boolean = attempt < MAX_RETRIES

  /**
   * Whether the service is started again: a scan still runs ([wanted]) but the service is gone
   * ([lost]: destroyed by the system, dataSync timeout, refused start) and the app is on screen,
   * where Android allows a foreground service start again.
   */
  fun reclaim(wanted: Boolean, running: Boolean, lost: Boolean, visible: Boolean): Boolean =
    wanted && !running && lost && visible
}
