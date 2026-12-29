package gr.digitalvault.app

import android.os.Bundle
import android.view.WindowManager
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.activity.compose.setContent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import kotlinx.coroutines.delay
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

class MainActivity : FragmentActivity() {
    var lastInteractionAt: Long = System.currentTimeMillis()
        private set

    override fun onUserInteraction() {
        super.onUserInteraction()
        lastInteractionAt = System.currentTimeMillis()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        setContent { VaultApp(this, VaultCrypto(this), BiometricVault(this)) }
    }
}

data class VaultEntry(val id: String, val title: String, val category: String, val username: String, val password: String, val notes: String) {
    fun toJson() = JSONObject().put("id", id).put("title", title).put("category", category).put("username", username).put("password", password).put("notes", notes)
    companion object { fun fromJson(o: JSONObject) = VaultEntry(o.optString("id", UUID.randomUUID().toString()), o.optString("title"), o.optString("category", "Γενικά"), o.optString("username"), o.optString("password"), o.optString("notes")) }
}

@Composable
// Keep password derivation and encrypted vault I/O off the main thread.
private fun VaultApp(activity: MainActivity, crypto: VaultCrypto, biometric: BiometricVault) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var dark by remember { mutableStateOf(true) }
    var master by remember { mutableStateOf<ByteArray?>(null) }
    var entries by remember { mutableStateOf(listOf<VaultEntry>()) }
    var categories by remember { mutableStateOf(defaultCategories) }
    var selectedCategory by remember { mutableStateOf<String?>(null) }
    var showCategories by remember { mutableStateOf(false) }
    var recoveryToShow by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf("") }
    var showAdd by remember { mutableStateOf(false) }
    var editing by remember { mutableStateOf<VaultEntry?>(null) }
    var recoveryMode by remember { mutableStateOf(false) }
    var search by remember { mutableStateOf("") }
    var revealIds by remember { mutableStateOf(setOf<String>()) }
    var biometricEnabled by remember { mutableStateOf(biometric.isEnabled()) }

    val lockVault = {
        master?.fill(0)
        master = null
        entries = emptyList()
        selectedCategory = null
        search = ""
        revealIds = emptySet()
    }

    DisposableEffect(activity, master) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP && master != null) lockVault()
        }
        activity.lifecycle.addObserver(observer)
        onDispose { activity.lifecycle.removeObserver(observer) }
    }

    LaunchedEffect(master) {
        while (master != null) {
            delay(5_000)
            if (System.currentTimeMillis() - activity.lastInteractionAt >= 120_000) lockVault()
        }
    }
    val colors = if (dark) darkColorScheme(primary = Color(0xFFD5B36A), background = Color(0xFF101820), surface = Color(0xFF1B2732), onSurface = Color(0xFFE9EDF0)) else lightColorScheme(primary = Color(0xFF806020), background = Color(0xFFF4F1E9), surface = Color.White)

    val exportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if (uri != null) runCatching { context.contentResolver.openOutputStream(uri)?.use { it.write(crypto.exportEncryptedBackup()) } }.onFailure { error = it.message ?: "Αποτυχία εξαγωγής." }
    }
    val importLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) runCatching {
            context.contentResolver.openInputStream(uri)?.use { input -> crypto.importEncryptedBackup(input.readBytes()) }
                ?: throw IllegalStateException("Δεν ήταν δυνατή η ανάγνωση του αντιγράφου.")
            biometric.disable()
            biometricEnabled = false
            lockVault()
            error = "Η επαναφορά ολοκληρώθηκε. Ξεκλείδωσε με το PIN ή το κλειδί ανάκτησης του αντιγράφου."
        }.onFailure { error = it.message ?: "Αποτυχία εισαγωγής." }
    }

    MaterialTheme(colorScheme = colors) {
        Surface(Modifier.fillMaxSize(), color = colors.background) {
            if (master == null) {
                AccessScreen(
                    exists = crypto.exists(), recoveryMode = recoveryMode,
                    onRecoveryMode = { recoveryMode = it },
                    onCreate = { pin ->
                        if (!busy) scope.launch {
                            busy = true
                            try {
                                val result = withContext(Dispatchers.IO) {
                                    val recovery = crypto.create(pin).recoveryKey
                                    val unlocked = crypto.unlockWithPin(pin)
                                    recovery to unlocked
                                }
                                recoveryToShow = result.first
                                master = result.second
                                entries = emptyList()
                                categories = defaultCategories
                            } catch (e: Exception) {
                                error = e.message ?: "Σφάλμα δημιουργίας."
                            } finally { busy = false }
                        }
                    },
                    onUnlock = { secret ->
                        if (!busy) scope.launch {
                            busy = true
                            try {
                                val loaded = withContext(Dispatchers.IO) {
                                    val unlocked = if (recoveryMode) crypto.unlockWithRecovery(secret) else crypto.unlockWithPin(secret)
                                    val vault = loadVault(crypto.load(unlocked))
                                    Triple(unlocked, vault.first, vault.second)
                                }
                                master = loaded.first
                                entries = loaded.second
                                categories = loaded.third
                                recoveryMode = false
                            } catch (e: Exception) {
                                error = e.message ?: "Αποτυχία ξεκλειδώματος."
                            } finally { busy = false }
                        }
                    },
                    error = error, onErrorDismiss = { error = "" }, onValidationError = { error = it }, dark = dark, onTheme = { dark = !dark }, busy = busy,
                    biometricAvailable = biometric.isAvailable(), biometricEnabled = biometricEnabled,
                    onBiometricUnlock = {
                        runCatching { biometric.beginUnlock() }.onSuccess { cipher ->
                            showBiometricPrompt(activity, cipher, "Ξεκλείδωμα χρηματοκιβωτίου", "Χρησιμοποίησε το βιομετρικό σου στοιχείο", { authenticatedCipher ->
                                runCatching {
                                    master = biometric.finishUnlock(authenticatedCipher)
                                    loadVault(crypto.load(master!!)).also { entries = it.first; categories = it.second }
                                }.onFailure { error = it.message ?: "Αποτυχία βιομετρικού ξεκλειδώματος." }
                            }, { error = it })
                        }.onFailure { error = it.message ?: "Το βιομετρικό ξεκλείδωμα δεν είναι διαθέσιμο." }
                    }
                )
            } else {
                VaultHome(
                    entries = entries, categories = categories, selectedCategory = selectedCategory,
                    onOpenFolder = { selectedCategory = it }, onBackToFolders = { selectedCategory = null },
                    search = search, onSearch = { search = it }, dark = dark, onTheme = { dark = !dark },
                    revealIds = revealIds, onReveal = { id -> revealIds = if (id in revealIds) revealIds - id else revealIds + id },
                    onAdd = { editing = null; showAdd = true }, onEdit = { editing = it; showAdd = true },
                    onDelete = { item -> entries = entries.filterNot { it.id == item.id }; crypto.save(master!!, vaultJson(entries, categories)) },
                    onBackup = { exportLauncher.launch("digital-vault-backup.dvb") },
                    onRestore = { importLauncher.launch(arrayOf("application/octet-stream", "*/*")) },
                    onEnableBiometric = {
                        runCatching { biometric.beginEnrollment(master!!) }.onSuccess { cipher ->
                            showBiometricPrompt(activity, cipher, "Ενεργοποίηση βιομετρικού", "Επιβεβαίωσε την ταυτότητά σου", { authenticatedCipher ->
                                runCatching { biometric.finishEnrollment(authenticatedCipher); biometricEnabled = biometric.isEnabled() }
                                    .onFailure { error = it.message ?: "Αποτυχία ενεργοποίησης." }
                            }, { error = it; biometric.disable() })
                        }.onFailure { error = it.message ?: "Το βιομετρικό δεν υποστηρίζεται." }
                    },
                    onDisableBiometric = { biometric.disable(); biometricEnabled = false },
                    biometricAvailable = biometric.isAvailable(), biometricEnabled = biometricEnabled,
                    onLock = lockVault, error = error, onErrorDismiss = { error = "" }, onManageCategories = { showCategories = true }
                )
                if (showAdd) EntryDialog(editing, categories, defaultCategory = selectedCategory ?: categories.firstOrNull() ?: "Γενικά", onDismiss = { showAdd = false }, onSave = { item ->
                    entries = if (entries.any { it.id == item.id }) entries.map { if (it.id == item.id) item else it } else entries + item
                    crypto.save(master!!, vaultJson(entries, categories)); showAdd = false
                })
                if (showCategories) CategoryDialog(categories, entries, onDismiss = { showCategories = false }, onSave = { names, updatedEntries ->
                    categories = names
                    entries = updatedEntries
                    crypto.save(master!!, vaultJson(entries, categories))
                })
            }
            recoveryToShow?.let { key ->
                AlertDialog(onDismissRequest = { recoveryToShow = null }, title = { Text("Κλειδί ανάκτησης") },
                    text = { Column { Text("Φύλαξέ το σε ασφαλές μέρος. Εμφανίζεται μόνο τώρα και απαιτείται αν ξεχάσεις το PIN."); Spacer(Modifier.height(12.dp)); Text(key, style = MaterialTheme.typography.titleMedium) } },
                    confirmButton = { TextButton(onClick = { recoveryToShow = null }) { Text("Το αποθήκευσα") } })
            }
        }
    }
}

@Composable
private fun AccessScreen(exists: Boolean, recoveryMode: Boolean, onRecoveryMode: (Boolean) -> Unit, onCreate: (String) -> Unit, onUnlock: (String) -> Unit, error: String, onErrorDismiss: () -> Unit, onValidationError: (String) -> Unit, dark: Boolean, onTheme: () -> Unit, busy: Boolean, biometricAvailable: Boolean, biometricEnabled: Boolean, onBiometricUnlock: () -> Unit) {
    var secret by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var show by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxSize().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) { IconButton(onClick = onTheme) { Icon(if (dark) Icons.Default.LightMode else Icons.Default.DarkMode, "Theme") } }
        Icon(Icons.Default.Security, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(72.dp))
        Spacer(Modifier.height(16.dp))
        Text("ΤΟ ΨΗΦΙΑΚΟ ΜΟΥ", style = MaterialTheme.typography.titleLarge)
        Text("ΧΡΗΜΑΤΟΚΙΒΩΤΙΟ", style = MaterialTheme.typography.headlineSmall, color = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.height(28.dp))
        Text(if (!exists) "Δημιουργία χρηματοκιβωτίου" else if (recoveryMode) "Ανάκτηση πρόσβασης" else "Ξεκλείδωμα", style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.height(12.dp))
        OutlinedTextField(secret, { secret = it }, label = { Text(if (!exists || !recoveryMode) "PIN (τουλάχιστον 6 ψηφία)" else "Κλειδί ανάκτησης") }, singleLine = true,
            visualTransformation = if (show || recoveryMode) VisualTransformation.None else PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = if (recoveryMode) KeyboardType.Ascii else KeyboardType.NumberPassword), trailingIcon = { IconButton(onClick = { show = !show }) { Icon(Icons.Default.Visibility, "Show") } }, modifier = Modifier.fillMaxWidth())
        if (!exists) OutlinedTextField(confirm, { confirm = it }, label = { Text("Επιβεβαίωση PIN") }, singleLine = true, visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword), modifier = Modifier.fillMaxWidth())
        Spacer(Modifier.height(16.dp))
        Button(onClick = { if (!exists) { if (secret != confirm) onValidationError("Τα PIN δεν είναι ίδια.") else onCreate(secret) } else onUnlock(secret) }, modifier = Modifier.fillMaxWidth().height(52.dp), enabled = !busy && secret.isNotBlank() && (exists || confirm.isNotBlank())) { if (busy) CircularProgressIndicator(modifier = Modifier.size(22.dp), strokeWidth = 2.dp) else Text(if (!exists) "Δημιουργία" else "Συνέχεια") }
        if (exists && biometricAvailable && biometricEnabled && !recoveryMode) {
            OutlinedButton(onClick = onBiometricUnlock, modifier = Modifier.fillMaxWidth()) {
                Icon(Icons.Default.Fingerprint, null); Spacer(Modifier.width(8.dp)); Text("Βιομετρικό ξεκλείδωμα")
            }
        }
        if (exists) TextButton(onClick = { onRecoveryMode(!recoveryMode); secret = "" }) { Text(if (recoveryMode) "Επιστροφή στο PIN" else "Ξέχασα το PIN – Ανάκτηση") }
        if (error.isNotBlank()) Text(error, color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(top = 12.dp))
        Spacer(Modifier.height(24.dp))
        Text("Τα δεδομένα αποθηκεύονται τοπικά και κρυπτογραφούνται στη συσκευή.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface.copy(alpha = .65f))
    }
}

@Composable
private fun VaultHome(
    entries: List<VaultEntry>, categories: List<String>, selectedCategory: String?,
    onOpenFolder: (String) -> Unit, onBackToFolders: () -> Unit,
    search: String, onSearch: (String) -> Unit, dark: Boolean, onTheme: () -> Unit,
    revealIds: Set<String>, onReveal: (String) -> Unit, onAdd: () -> Unit,
    onEdit: (VaultEntry) -> Unit, onDelete: (VaultEntry) -> Unit,
    onBackup: () -> Unit, onRestore: () -> Unit,
    onEnableBiometric: () -> Unit, onDisableBiometric: () -> Unit,
    biometricAvailable: Boolean, biometricEnabled: Boolean, onLock: () -> Unit,
    error: String, onErrorDismiss: () -> Unit, onManageCategories: () -> Unit
) {
    var confirmRestore by remember { mutableStateOf(false) }
    val folderEntries = selectedCategory?.let { folder -> entries.filter { it.category == folder } }.orEmpty()
    val filtered = folderEntries.filter { (it.title + it.username + it.notes).contains(search, true) }
    Column(Modifier.fillMaxSize().padding(horizontal = 18.dp)) {
        Row(Modifier.fillMaxWidth().padding(top = 12.dp), verticalAlignment = Alignment.CenterVertically) {
            if (selectedCategory != null) IconButton(onClick = { onBackToFolders(); onSearch("") }) { Icon(Icons.Default.ArrowBack, "Πίσω στους φακέλους") }
            Column(Modifier.weight(1f)) {
                Text("ΤΟ ΨΗΦΙΑΚΟ ΜΟΥ", style = MaterialTheme.typography.titleMedium)
                Text(if (selectedCategory == null) "ΦΑΚΕΛΟΙ" else selectedCategory, color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.titleLarge)
            }
            IconButton(onClick = onTheme) { Icon(if (dark) Icons.Default.LightMode else Icons.Default.DarkMode, "Theme") }
            IconButton(onClick = onLock) { Icon(Icons.Default.Lock, "Lock") }
        }
        Spacer(Modifier.height(12.dp))
        if (biometricAvailable) TextButton(onClick = if (biometricEnabled) onDisableBiometric else onEnableBiometric, modifier = Modifier.fillMaxWidth()) {
            Icon(Icons.Default.Fingerprint, null); Spacer(Modifier.width(6.dp))
            Text(if (biometricEnabled) "Απενεργοποίηση βιομετρικού" else "Ενεργοποίηση βιομετρικού ξεκλειδώματος")
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = onBackup, modifier = Modifier.weight(1f)) { Icon(Icons.Default.Backup, null); Spacer(Modifier.width(6.dp)); Text("Backup") }
            OutlinedButton(onClick = { confirmRestore = true }, modifier = Modifier.weight(1f)) { Icon(Icons.Default.Restore, null); Spacer(Modifier.width(6.dp)); Text("Επαναφορά") }
        }
        Spacer(Modifier.height(12.dp))
        if (selectedCategory == null) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text("Οι φάκελοί μου (${categories.size})", style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                TextButton(onClick = onManageCategories) { Icon(Icons.Default.FolderOpen, null); Text("Διαχείριση") }
            }
            if (categories.isEmpty()) Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text("Δεν υπάρχουν φάκελοι. Δημιούργησε έναν από τη Διαχείριση.")
            } else LazyColumn(contentPadding = PaddingValues(bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                items(categories, key = { it }) { folder ->
                    val count = entries.count { it.category == folder }
                    Card(onClick = { onOpenFolder(folder) }, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
                        Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 18.dp), verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.Folder, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(34.dp))
                            Spacer(Modifier.width(14.dp))
                            Column(Modifier.weight(1f)) {
                                Text(folder, style = MaterialTheme.typography.titleMedium)
                                Text("$count στοιχεία", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface.copy(alpha = .65f))
                            }
                            Icon(Icons.Default.ChevronRight, null)
                        }
                    }
                }
            }
        } else {
            OutlinedTextField(search, onSearch, modifier = Modifier.fillMaxWidth(), singleLine = true,
                placeholder = { Text("Αναζήτηση στον φάκελο...") }, leadingIcon = { Icon(Icons.Default.Search, null) })
            Spacer(Modifier.height(10.dp))
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text("Στοιχεία (${folderEntries.size})", style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                FilledTonalButton(onClick = onAdd) { Icon(Icons.Default.Add, null); Text("Νέο στοιχείο") }
            }
            Spacer(Modifier.height(8.dp))
            if (filtered.isEmpty()) Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text(if (folderEntries.isEmpty()) "Ο φάκελος είναι άδειος.\nΠρόσθεσε το πρώτο στοιχείο." else "Δεν βρέθηκαν αποτελέσματα.",
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = .65f))
            } else LazyColumn(contentPadding = PaddingValues(bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                items(filtered, key = { it.id }) { item ->
                    Card(Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
                        Column(Modifier.padding(14.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Column(Modifier.weight(1f)) { Text(item.title, style = MaterialTheme.typography.titleMedium) }
                                IconButton(onClick = { onEdit(item) }) { Icon(Icons.Default.Edit, "Edit") }
                                IconButton(onClick = { onDelete(item) }) { Icon(Icons.Default.Delete, "Delete") }
                            }
                            if (item.username.isNotBlank()) Text("Username: ${item.username}")
                            if (item.password.isNotBlank()) Row(verticalAlignment = Alignment.CenterVertically) {
                                Text("Password: ")
                                Text(if (item.id in revealIds) item.password else "••••••••", modifier = Modifier.weight(1f))
                                IconButton(onClick = { onReveal(item.id) }) { Icon(if (item.id in revealIds) Icons.Default.VisibilityOff else Icons.Default.Visibility, "Reveal") }
                            }
                            if (item.notes.isNotBlank()) Text(item.notes, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
        if (confirmRestore) AlertDialog(onDismissRequest = { confirmRestore = false }, title = { Text("Επαναφορά αντιγράφου") },
            text = { Text("Τα υπάρχοντα δεδομένα θα αντικατασταθούν από το κρυπτογραφημένο αντίγραφο. Συνέχεια;") },
            confirmButton = { TextButton(onClick = { confirmRestore = false; onRestore() }) { Text("Συνέχεια") } },
            dismissButton = { TextButton(onClick = { confirmRestore = false }) { Text("Ακύρωση") } })
        if (error.isNotBlank()) AlertDialog(onDismissRequest = onErrorDismiss, confirmButton = { TextButton(onClick = onErrorDismiss) { Text("OK") } }, text = { Text(error) })
    }
}

@Composable
private fun EntryDialog(existing: VaultEntry?, categories: List<String>, defaultCategory: String, onDismiss: () -> Unit, onSave: (VaultEntry) -> Unit) {
    var title by remember { mutableStateOf(existing?.title ?: "") }
    var category by remember { mutableStateOf(existing?.category?.takeIf { it in categories } ?: defaultCategory) }
    var username by remember { mutableStateOf(existing?.username ?: "") }
    var password by remember { mutableStateOf(existing?.password ?: "") }
    var notes by remember { mutableStateOf(existing?.notes ?: "") }
    AlertDialog(onDismissRequest = onDismiss, title = { Text(if (existing == null) "Νέα καταχώριση" else "Επεξεργασία") },
        text = { Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(title, { title = it }, label = { Text("Τίτλος") }, singleLine = true)
            var expanded by remember { mutableStateOf(false) }
            Box { OutlinedButton(onClick = { expanded = true }, modifier = Modifier.fillMaxWidth()) { Text("Κατηγορία: $category") }; DropdownMenu(expanded, { expanded = false }) { categories.forEach { DropdownMenuItem(text = { Text(it) }, onClick = { category = it; expanded = false }) } } }
            OutlinedTextField(username, { username = it }, label = { Text("Username / Στοιχείο") }, singleLine = true)
            OutlinedTextField(password, { password = it }, label = { Text("Κωδικός / Αριθμός") }, singleLine = true)
            OutlinedTextField(notes, { notes = it }, label = { Text("Σημειώσεις") }, minLines = 2)
        } }, confirmButton = { Button(onClick = { if (title.isNotBlank()) onSave(VaultEntry(existing?.id ?: UUID.randomUUID().toString(), title.trim(), category, username, password, notes)) }, enabled = title.isNotBlank()) { Text("Αποθήκευση") } }, dismissButton = { TextButton(onClick = onDismiss) { Text("Ακύρωση") } })
}

private val defaultCategories = listOf("Κωδικοί", "Σημειώσεις", "Τραπεζικά", "Έγγραφα", "Προσωπικά", "Γενικά")
private fun loadVault(json: String): Pair<List<VaultEntry>, List<String>> = runCatching {
    val root = JSONObject(json)
    val array = root.optJSONArray("entries") ?: JSONArray()
    val values = (0 until array.length()).map { VaultEntry.fromJson(array.getJSONObject(it)) }
    val rawCategories = root.optJSONArray("categories")
    val names = if (rawCategories == null) defaultCategories else (0 until rawCategories.length()).map { rawCategories.getString(it).trim() }.filter { it.isNotBlank() }.distinct()
    values to names.ifEmpty { defaultCategories }
}.getOrElse { runCatching { val a = JSONArray(json); (0 until a.length()).map { VaultEntry.fromJson(a.getJSONObject(it)) } to defaultCategories }.getOrDefault(emptyList<VaultEntry>() to defaultCategories) }
private fun vaultJson(entries: List<VaultEntry>, categories: List<String>) = JSONObject()
    .put("entries", JSONArray().apply { entries.forEach { put(it.toJson()) } })
    .put("categories", JSONArray().apply { categories.forEach { put(it) } }).toString()

@Composable
private fun CategoryDialog(categories: List<String>, entries: List<VaultEntry>, onDismiss: () -> Unit, onSave: (List<String>, List<VaultEntry>) -> Unit) {
    var edited by remember(categories) { mutableStateOf(categories) }
    var newName by remember { mutableStateOf("") }
    var renameTarget by remember { mutableStateOf<String?>(null) }
    var renameValue by remember { mutableStateOf("") }
    var deleteTarget by remember { mutableStateOf<String?>(null) }
    var renames by remember { mutableStateOf(emptyMap<String, String>()) }
    AlertDialog(onDismissRequest = onDismiss, title = { Text("Διαχείριση κατηγοριών") },
        text = { Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(newName, { newName = it }, modifier = Modifier.weight(1f), singleLine = true, label = { Text("Νέα κατηγορία") })
                IconButton(onClick = { val n = newName.trim(); if (n.isNotEmpty() && edited.none { it.equals(n, true) }) { edited = edited + n; newName = "" } }) { Icon(Icons.Default.Add, "Προσθήκη") }
            }
            edited.forEach { c -> Row(verticalAlignment = Alignment.CenterVertically) {
                Text(c, modifier = Modifier.weight(1f))
                IconButton(onClick = { renameTarget = c; renameValue = c }) { Icon(Icons.Default.Edit, "Μετονομασία") }
                IconButton(onClick = { if (edited.size > 1) deleteTarget = c }) { Icon(Icons.Default.Delete, "Διαγραφή") }
            } }
        } },
        confirmButton = { TextButton(onClick = { val fallback = edited.first(); onSave(edited, entries.map { e -> val renamed = renames[e.category]; if (renamed != null) e.copy(category = renamed) else if (e.category in edited) e else e.copy(category = fallback) }); onDismiss() }) { Text("Αποθήκευση") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Ακύρωση") } })
    renameTarget?.let { old -> AlertDialog(onDismissRequest = { renameTarget = null }, title = { Text("Μετονομασία κατηγορίας") }, text = { OutlinedTextField(renameValue, { renameValue = it }, singleLine = true) }, confirmButton = { TextButton(onClick = { val n = renameValue.trim(); if (n.isNotEmpty() && edited.none { it.equals(n, true) && it != old }) { edited = edited.map { if (it == old) n else it }; renames = renames + (old to n); renameTarget = null } }) { Text("Αποθήκευση") } }, dismissButton = { TextButton(onClick = { renameTarget = null }) { Text("Άκυρο") } }) }
    deleteTarget?.let { target -> AlertDialog(onDismissRequest = { deleteTarget = null }, title = { Text("Διαγραφή κατηγορίας") }, text = { Text("Οι καταχωρίσεις θα μεταφερθούν στην πρώτη διαθέσιμη κατηγορία.") }, confirmButton = { TextButton(onClick = { edited = edited.filterNot { it == target }; deleteTarget = null }) { Text("Διαγραφή") } }, dismissButton = { TextButton(onClick = { deleteTarget = null }) { Text("Ακύρωση") } }) }
}
