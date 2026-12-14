package app.sinon.focars.platform

import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.net.Uri
import android.os.Message
import android.view.View
import android.webkit.ConsoleMessage
import android.webkit.GeolocationPermissions
import android.webkit.JsPromptResult
import android.webkit.JsResult
import android.webkit.MimeTypeMap
import android.webkit.PermissionRequest
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebView
import androidx.activity.ComponentActivity
import androidx.activity.result.ActivityResult
import androidx.activity.result.contract.ActivityResultContracts

/**
 * Chrome client of the app WebView. It wraps the one Tauri installs and keeps its dialogs, title and
 * console handling, but answers permission prompts and file choosers itself:
 * - every request gets its own result slot ([ResultSlots]) registered on the Activity's result
 *   registry, so a camera prompt and a file chooser at the same time no longer overwrite each
 *   other's listener (the losing request used to hang);
 * - results are read null-safely (some OEM camera and picker apps return RESULT_OK without data);
 * - only the app page may get media resources, and only those whose Android permissions the app
 *   declares; geolocation is answered without a prompt (the app never asks for it).
 * Open requests are answered with null when the Activity is destroyed ([cancelAll]).
 */
class FocaChromeClient(private val activity: ComponentActivity, private val inner: WebChromeClient) : WebChromeClient() {
  private val perms = ResultSlots<Boolean>("foca-perm")
  private val results = ResultSlots<ActivityResult>("foca-result")

  fun cancelAll() {
    perms.cancelAll()
    results.cancelAll()
  }

  private fun declared(): Set<String> = try {
    @Suppress("DEPRECATION")
    activity.packageManager.getPackageInfo(activity.packageName, PackageManager.GET_PERMISSIONS).requestedPermissions?.toSet() ?: emptySet()
  } catch (_: Throwable) { emptySet() }

  private fun requestPermissions(list: Array<String>, listener: (Boolean?) -> Unit) {
    val key = perms.open(listener)
    try {
      var launcher: androidx.activity.result.ActivityResultLauncher<Array<String>>? = null
      launcher = activity.activityResultRegistry.register(key, ActivityResultContracts.RequestMultiplePermissions()) { granted ->
        launcher?.unregister()
        perms.deliver(key, granted.isNotEmpty() && granted.values.all { it })
      }
      launcher.launch(list)
    } catch (e: Throwable) {
      FLog.w("WebView: запрос разрешений", e)
      perms.deliver(key, false)
    }
  }

  private fun launchForResult(intent: Intent, listener: (ActivityResult?) -> Unit) {
    val key = results.open(listener)
    try {
      var launcher: androidx.activity.result.ActivityResultLauncher<Intent>? = null
      launcher = activity.activityResultRegistry.register(key, ActivityResultContracts.StartActivityForResult()) { r ->
        launcher?.unregister()
        results.deliver(key, r)
      }
      launcher.launch(intent)
    } catch (e: ActivityNotFoundException) {
      results.deliver(key, null)
    } catch (e: Throwable) {
      FLog.w("WebView: запуск выбора", e)
      results.deliver(key, null)
    }
  }

  override fun onPermissionRequest(request: PermissionRequest) {
    val origin = try { request.origin?.toString() } catch (_: Throwable) { null }
    if (!BridgeLogic.originAllowed(origin)) { request.deny(); return }
    val grant = ChromeLogic.grantable(request.resources?.toList().orEmpty(), declared())
    if (grant.isEmpty()) { request.deny(); return }
    val need = ChromeLogic.permissionsFor(grant)
      .filter { activity.checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
    if (need.isEmpty()) { request.grant(grant.toTypedArray()); return }
    requestPermissions(need.toTypedArray()) { ok ->
      try { if (ok == true) request.grant(grant.toTypedArray()) else request.deny() } catch (_: Throwable) {}
    }
  }

  override fun onGeolocationPermissionsShowPrompt(origin: String?, callback: GeolocationPermissions.Callback?) {
    callback?.invoke(origin, false, false)
  }

  override fun onShowFileChooser(webView: WebView?, callback: ValueCallback<Array<Uri>>?, params: FileChooserParams?): Boolean {
    if (callback == null) return false
    val intent = try { params?.createIntent() } catch (_: Throwable) { null }
      ?: Intent(Intent.ACTION_GET_CONTENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*")
    if (params?.mode == FileChooserParams.MODE_OPEN_MULTIPLE) intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
    val mimes = ChromeLogic.mimeTypes(params?.acceptTypes?.toList().orEmpty()) { MimeTypeMap.getSingleton().getMimeTypeFromExtension(it) }
    if (mimes.size > 1) intent.putExtra(Intent.EXTRA_MIME_TYPES, mimes.toTypedArray())
    intent.type = if (mimes.size == 1) mimes[0] else "*/*"
    launchForResult(intent) { r ->
      val data = r?.data
      val clip = data?.clipData?.let { c -> (0 until c.itemCount).map { c.getItemAt(it)?.uri } }
      val uris = ChromeLogic.chooserResult(r?.resultCode == android.app.Activity.RESULT_OK, clip, data?.data)
      try { callback.onReceiveValue(uris?.toTypedArray()) } catch (_: Throwable) {}
    }
    return true
  }

  // Everything else stays with the Tauri client.
  override fun onShowCustomView(view: View?, callback: CustomViewCallback?) = inner.onShowCustomView(view, callback)
  override fun onHideCustomView() = inner.onHideCustomView()
  override fun getDefaultVideoPoster(): Bitmap? = inner.defaultVideoPoster
  override fun onJsAlert(view: WebView?, url: String?, message: String?, result: JsResult?): Boolean = inner.onJsAlert(view, url, message, result)
  override fun onJsConfirm(view: WebView?, url: String?, message: String?, result: JsResult?): Boolean = inner.onJsConfirm(view, url, message, result)
  override fun onJsPrompt(view: WebView?, url: String?, message: String?, defaultValue: String?, result: JsPromptResult?): Boolean =
    inner.onJsPrompt(view, url, message, defaultValue, result)
  override fun onConsoleMessage(consoleMessage: ConsoleMessage?): Boolean = inner.onConsoleMessage(consoleMessage)
  override fun onReceivedTitle(view: WebView?, title: String?) = inner.onReceivedTitle(view, title)
  override fun onProgressChanged(view: WebView?, newProgress: Int) = inner.onProgressChanged(view, newProgress)
  override fun onCreateWindow(view: WebView?, isDialog: Boolean, isUserGesture: Boolean, resultMsg: Message?): Boolean =
    inner.onCreateWindow(view, isDialog, isUserGesture, resultMsg)
  override fun onCloseWindow(window: WebView?) = inner.onCloseWindow(window)
}
