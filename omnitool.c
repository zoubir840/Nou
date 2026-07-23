#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <gui/view_dispatcher.h>
#include <gui/modules/submenu.h>
#include <gui/modules/popup.h>
#include <gui/modules/text_box.h>
#include <storage/storage.h>
#include <dialogs/dialogs.h>
#include <math.h>
#include <string.h>

// --- CONSTANTES D'ANALYSE ---
#define OMNI_READ_CHUNK_SIZE   512
#define OMNI_PREVIEW_MAX_SIZE  512
#define OMNI_PREVIEW_MAX_LINES 10
#define OMNI_SCAN_MAX_DEPTH    6
#define OMNI_SCAN_MAX_ITEMS    3000

// --- ENUMERATIONS ---
typedef enum {
    OmniViewSubmenuMain,
    OmniViewSubmenuNFC,
    OmniViewSubmenuSubGhz,
    OmniViewSubmenuData,
    OmniViewPopupWait,
    OmniViewTextBox,
} OmniView;

typedef enum {
    OmniEventMenuNFC,
    OmniEventMenuSubGhz,
    OmniEventMenuRFID,
    OmniEventMenuInfrared,
    OmniEventMenuHiddenPins,
    OmniEventMenuDataAnalysis,
    OmniEventNFCFuzzer,
    OmniEventNFCMifareDict,
    OmniEventSubGhzRawScan,
    OmniEventSubGhzCC1101Debug,
    OmniEventDataAnalyzeFile,
    OmniEventDataSdInfo,
} OmniEvent;

// --- STRUCTURE DE L'APP ---
typedef struct {
    Gui* gui;
    Storage* storage;
    DialogsApp* dialogs;
    ViewDispatcher* view_dispatcher;
    Submenu* submenu_main;
    Submenu* submenu_nfc;
    Submenu* submenu_subghz;
    Submenu* submenu_data;
    Popup* popup;
    TextBox* text_box;
    FuriString* report;
} OmniApp;

// --- STATISTIQUES DE DOSSIER ---
typedef struct {
    uint32_t dir_count;
    uint32_t file_count;
    uint32_t sub_count;
    uint32_t nfc_count;
    uint32_t ir_count;
    uint32_t rfid_count;
    uint64_t total_size;
    uint32_t items_seen;
    bool truncated;
} OmniFileStats;

// --- CALLBACKS DE NAVIGATION ---
static bool omni_navigation_exit_callback(void* context) {
    OmniApp* app = context;
    view_dispatcher_stop(app->view_dispatcher);
    return true;
}

static uint32_t omni_navigation_back_to_main_callback(void* context) {
    UNUSED(context);
    return OmniViewSubmenuMain;
}

static uint32_t omni_navigation_back_to_data_callback(void* context) {
    UNUSED(context);
    return OmniViewSubmenuData;
}

// --- OUTILS D'ANALYSE ---
static bool omni_is_printable(uint8_t b) {
    return (b >= 0x20 && b <= 0x7E) || b == '\n' || b == '\r' || b == '\t';
}

static bool omni_name_ends_with_ci(const char* name, const char* suffix) {
    size_t name_len = strlen(name);
    size_t suffix_len = strlen(suffix);
    if(suffix_len > name_len) return false;

    const char* tail = name + (name_len - suffix_len);
    for(size_t i = 0; i < suffix_len; i++) {
        char a = tail[i];
        char b = suffix[i];
        if(a >= 'A' && a <= 'Z') a += 32;
        if(b >= 'A' && b <= 'Z') b += 32;
        if(a != b) return false;
    }
    return true;
}

// Analyse un fichier: taille, apercu texte, entropie, ratio d'octets imprimables.
static void omni_analyze_file_at(OmniApp* app, const char* path) {
    furi_string_reset(app->report);
    furi_string_cat_printf(app->report, "Fichier:\n%s\n\n", path);

    File* file = storage_file_alloc(app->storage);
    bool opened = storage_file_open(file, path, FSAM_READ, FSOM_OPEN_EXISTING);

    if(!opened) {
        furi_string_cat_str(app->report, "Erreur: impossible d'ouvrir le fichier.\n");
        storage_file_close(file);
        storage_file_free(file);
        return;
    }

    uint64_t size = storage_file_size(file);
    furi_string_cat_printf(app->report, "Taille: %llu octets\n", (unsigned long long)size);

    uint32_t histogram[256] = {0};
    uint32_t printable_count = 0;
    uint32_t newline_count = 0;
    uint64_t total_read = 0;

    uint8_t buffer[OMNI_READ_CHUNK_SIZE];
    uint8_t preview[OMNI_PREVIEW_MAX_SIZE];
    size_t preview_len = 0;

    size_t bytes_read;
    while((bytes_read = storage_file_read(file, buffer, sizeof(buffer))) > 0) {
        for(size_t i = 0; i < bytes_read; i++) {
            uint8_t b = buffer[i];
            histogram[b]++;
            if(omni_is_printable(b)) printable_count++;
            if(b == '\n') newline_count++;
        }

        if(preview_len < OMNI_PREVIEW_MAX_SIZE) {
            size_t to_copy = bytes_read;
            if(preview_len + to_copy > OMNI_PREVIEW_MAX_SIZE) {
                to_copy = OMNI_PREVIEW_MAX_SIZE - preview_len;
            }
            memcpy(preview + preview_len, buffer, to_copy);
            preview_len += to_copy;
        }

        total_read += bytes_read;

        if(storage_file_eof(file)) break;
    }

    storage_file_close(file);
    storage_file_free(file);

    float entropy = 0.0f;
    if(total_read > 0) {
        for(int i = 0; i < 256; i++) {
            if(histogram[i] == 0) continue;
            float p = (float)histogram[i] / (float)total_read;
            entropy -= p * log2f(p);
        }
    }

    float printable_ratio = total_read > 0 ? (100.0f * printable_count / total_read) : 0.0f;
    bool looks_text = printable_ratio > 85.0f;

    furi_string_cat_printf(
        app->report, "Type: %s\n\n", looks_text ? "Texte (probable)" : "Binaire");

    if(looks_text && preview_len > 0) {
        furi_string_cat_str(app->report, "--- Apercu du contenu ---\n");
        size_t line_count = 0;
        size_t line_start = 0;
        for(size_t i = 0; i < preview_len && line_count < OMNI_PREVIEW_MAX_LINES; i++) {
            bool is_last = (i == preview_len - 1);
            if(preview[i] == '\n' || is_last) {
                size_t line_len = i - line_start + ((preview[i] == '\n') ? 0 : 1);
                if(line_len > 0) {
                    furi_string_cat_printf(
                        app->report, "%.*s\n", (int)line_len, (const char*)(preview + line_start));
                    line_count++;
                }
                line_start = i + 1;
            }
        }
        furi_string_cat_str(app->report, "\n");
    }

    int max_index = 0;
    for(int i = 1; i < 256; i++) {
        if(histogram[i] > histogram[max_index]) max_index = i;
    }

    furi_string_cat_str(app->report, "--- Statistiques ---\n");
    furi_string_cat_printf(app->report, "Lignes (approx): %lu\n", (unsigned long)newline_count);
    furi_string_cat_printf(app->report, "Entropie: %.2f bits/octet\n", (double)entropy);
    furi_string_cat_printf(app->report, "Imprimables: %.1f%%\n", (double)printable_ratio);
    if(total_read > 0) {
        furi_string_cat_printf(
            app->report,
            "Octet frequent: 0x%02X (%.1f%%)\n",
            max_index,
            (double)(100.0f * histogram[max_index] / total_read));
    }
}

// Ouvre le navigateur de fichiers puis analyse le fichier choisi.
static bool omni_action_analyze_file(OmniApp* app) {
    FuriString* path = furi_string_alloc_set_str(STORAGE_EXT_PATH_PREFIX);
    FuriString* result_path = furi_string_alloc();

    DialogsFileBrowserOptions browser_options;
    dialog_file_browser_set_basic_options(&browser_options, "*", NULL);
    browser_options.base_path = STORAGE_EXT_PATH_PREFIX;

    bool picked = dialog_file_browser_show(app->dialogs, result_path, path, &browser_options);
    furi_string_free(path);

    if(picked) {
        omni_analyze_file_at(app, furi_string_get_cstr(result_path));
    }

    furi_string_free(result_path);
    return picked;
}

// Parcourt recursivement un dossier pour compter fichiers/dossiers par type.
static void
    omni_scan_directory(Storage* storage, const char* path, OmniFileStats* stats, int depth) {
    if(stats->truncated) return;
    if(depth > OMNI_SCAN_MAX_DEPTH) return;

    File* dir = storage_file_alloc(storage);
    if(!storage_dir_open(dir, path)) {
        storage_file_free(dir);
        return;
    }

    FileInfo file_info;
    char name[256];

    while(storage_dir_read(dir, &file_info, name, sizeof(name))) {
        if(stats->items_seen >= OMNI_SCAN_MAX_ITEMS) {
            stats->truncated = true;
            break;
        }
        stats->items_seen++;

        if(file_info.flags & FSF_DIRECTORY) {
            stats->dir_count++;
            FuriString* sub_path = furi_string_alloc_printf("%s/%s", path, name);
            omni_scan_directory(storage, furi_string_get_cstr(sub_path), stats, depth + 1);
            furi_string_free(sub_path);
        } else {
            stats->file_count++;
            stats->total_size += file_info.size;
            if(omni_name_ends_with_ci(name, ".sub")) {
                stats->sub_count++;
            } else if(omni_name_ends_with_ci(name, ".nfc")) {
                stats->nfc_count++;
            } else if(omni_name_ends_with_ci(name, ".ir")) {
                stats->ir_count++;
            } else if(omni_name_ends_with_ci(name, ".rfid")) {
                stats->rfid_count++;
            }
        }

        if(stats->truncated) break;
    }

    storage_dir_close(dir);
    storage_file_free(dir);
}

// Construit le rapport d'espace disque et de contenu de la carte SD.
static void omni_action_sd_info(OmniApp* app) {
    furi_string_reset(app->report);
    furi_string_cat_str(app->report, "=== Carte SD ===\n\n");

    uint64_t total_space = 0;
    uint64_t free_space = 0;
    FS_Error err =
        storage_common_fs_info(app->storage, STORAGE_EXT_PATH_PREFIX, &total_space, &free_space);

    if(err != FSE_OK) {
        furi_string_cat_printf(app->report, "Erreur: %s\n", storage_error_get_desc(err));
        return;
    }

    uint64_t used_space = total_space - free_space;
    float total_mb = (float)total_space / (1024.0f * 1024.0f);
    float free_mb = (float)free_space / (1024.0f * 1024.0f);
    float used_mb = (float)used_space / (1024.0f * 1024.0f);
    float used_pct = total_space > 0 ? (100.0f * used_space / total_space) : 0.0f;

    furi_string_cat_printf(app->report, "Espace total: %.1f Mo\n", (double)total_mb);
    furi_string_cat_printf(app->report, "Espace libre: %.1f Mo\n", (double)free_mb);
    furi_string_cat_printf(
        app->report, "Espace utilise: %.1f Mo (%.1f%%)\n\n", (double)used_mb, (double)used_pct);

    SDInfo sd_info;
    if(storage_sd_info(app->storage, &sd_info) == FSE_OK) {
        furi_string_cat_printf(
            app->report, "Systeme de fichiers: %s\n", sd_api_get_fs_type_text(sd_info.fs_type));
        furi_string_cat_printf(app->report, "Nom carte: %s\n\n", sd_info.label);
    }

    furi_string_cat_str(app->report, "--- Contenu de /ext ---\n");

    OmniFileStats stats = {0};
    omni_scan_directory(app->storage, STORAGE_EXT_PATH_PREFIX, &stats, 0);

    furi_string_cat_printf(app->report, "Dossiers: %lu\n", (unsigned long)stats.dir_count);
    furi_string_cat_printf(app->report, "Fichiers: %lu\n", (unsigned long)stats.file_count);
    furi_string_cat_printf(
        app->report,
        "Taille totale: %.2f Mo\n",
        (double)((float)stats.total_size / (1024.0f * 1024.0f)));
    furi_string_cat_printf(
        app->report,
        ".sub: %lu   .nfc: %lu\n",
        (unsigned long)stats.sub_count,
        (unsigned long)stats.nfc_count);
    furi_string_cat_printf(
        app->report,
        ".ir: %lu   .rfid: %lu\n",
        (unsigned long)stats.ir_count,
        (unsigned long)stats.rfid_count);

    if(stats.truncated) {
        furi_string_cat_str(app->report, "\n(Analyse partielle: trop de fichiers)\n");
    }
}

// --- CALLBACKS ---
static void omni_submenu_callback(void* context, uint32_t index) {
    OmniApp* app = context;

    switch(index) {
    case OmniEventMenuNFC:
        view_dispatcher_switch_to_view(app->view_dispatcher, OmniViewSubmenuNFC);
        break;
    case OmniEventMenuSubGhz:
        view_dispatcher_switch_to_view(app->view_dispatcher, OmniViewSubmenuSubGhz);
        break;
    case OmniEventMenuDataAnalysis:
        view_dispatcher_switch_to_view(app->view_dispatcher, OmniViewSubmenuData);
        break;
    case OmniEventNFCFuzzer:
        popup_set_header(app->popup, "NFC Actif", 64, 10, AlignCenter, AlignTop);
        popup_set_text(app->popup, "Simulation de trames...", 64, 30, AlignCenter, AlignTop);
        view_dispatcher_switch_to_view(app->view_dispatcher, OmniViewPopupWait);
        break;
    case OmniEventSubGhzCC1101Debug:
        popup_set_header(app->popup, "SubGhz Debug", 64, 10, AlignCenter, AlignTop);
        popup_set_text(app->popup, "Puce CC1101 Isolee", 64, 30, AlignCenter, AlignTop);
        view_dispatcher_switch_to_view(app->view_dispatcher, OmniViewPopupWait);
        break;
    case OmniEventMenuHiddenPins:
        popup_set_header(app->popup, "GPIO Access", 64, 10, AlignCenter, AlignTop);
        popup_set_text(app->popup, "Broches en mode OUTPUT", 64, 30, AlignCenter, AlignTop);
        view_dispatcher_switch_to_view(app->view_dispatcher, OmniViewPopupWait);
        break;
    case OmniEventDataAnalyzeFile:
        if(omni_action_analyze_file(app)) {
            text_box_set_focus(app->text_box, TextBoxFocusStart);
            view_dispatcher_switch_to_view(app->view_dispatcher, OmniViewTextBox);
        }
        break;
    case OmniEventDataSdInfo:
        omni_action_sd_info(app);
        text_box_set_focus(app->text_box, TextBoxFocusStart);
        view_dispatcher_switch_to_view(app->view_dispatcher, OmniViewTextBox);
        break;
    }
}

// --- ALLOCATION ---
static OmniApp* omni_app_alloc() {
    OmniApp* app = malloc(sizeof(OmniApp));

    app->view_dispatcher = view_dispatcher_alloc();
    app->submenu_main = submenu_alloc();
    app->submenu_nfc = submenu_alloc();
    app->submenu_subghz = submenu_alloc();
    app->submenu_data = submenu_alloc();
    app->popup = popup_alloc();
    app->text_box = text_box_alloc();
    app->report = furi_string_alloc();

    submenu_add_item(
        app->submenu_main, "1. Ultimate NFC", OmniEventMenuNFC, omni_submenu_callback, app);
    submenu_add_item(
        app->submenu_main, "2. Sub-GHz & CC1101", OmniEventMenuSubGhz, omni_submenu_callback, app);
    submenu_add_item(
        app->submenu_main,
        "3. GPIO & Modules",
        OmniEventMenuHiddenPins,
        omni_submenu_callback,
        app);
    submenu_add_item(
        app->submenu_main,
        "4. Analyse de Donnees",
        OmniEventMenuDataAnalysis,
        omni_submenu_callback,
        app);

    submenu_add_item(
        app->submenu_nfc, "NFC Operations", OmniEventNFCFuzzer, omni_submenu_callback, app);
    submenu_add_item(
        app->submenu_subghz,
        "CC1101 Debug Registers",
        OmniEventSubGhzCC1101Debug,
        omni_submenu_callback,
        app);

    submenu_add_item(
        app->submenu_data,
        "Analyser un fichier",
        OmniEventDataAnalyzeFile,
        omni_submenu_callback,
        app);
    submenu_add_item(
        app->submenu_data, "Infos carte SD", OmniEventDataSdInfo, omni_submenu_callback, app);

    view_dispatcher_add_view(
        app->view_dispatcher, OmniViewSubmenuMain, submenu_get_view(app->submenu_main));
    view_dispatcher_add_view(
        app->view_dispatcher, OmniViewSubmenuNFC, submenu_get_view(app->submenu_nfc));
    view_dispatcher_add_view(
        app->view_dispatcher, OmniViewSubmenuSubGhz, submenu_get_view(app->submenu_subghz));
    view_dispatcher_add_view(
        app->view_dispatcher, OmniViewSubmenuData, submenu_get_view(app->submenu_data));
    view_dispatcher_add_view(app->view_dispatcher, OmniViewPopupWait, popup_get_view(app->popup));
    view_dispatcher_add_view(
        app->view_dispatcher, OmniViewTextBox, text_box_get_view(app->text_box));

    view_dispatcher_set_event_callback_context(app->view_dispatcher, app);
    view_dispatcher_set_navigation_event_callback(
        app->view_dispatcher, omni_navigation_exit_callback);
    view_set_previous_callback(
        submenu_get_view(app->submenu_nfc), omni_navigation_back_to_main_callback);
    view_set_previous_callback(
        submenu_get_view(app->submenu_subghz), omni_navigation_back_to_main_callback);
    view_set_previous_callback(
        submenu_get_view(app->submenu_data), omni_navigation_back_to_main_callback);
    view_set_previous_callback(popup_get_view(app->popup), omni_navigation_back_to_main_callback);
    view_set_previous_callback(
        text_box_get_view(app->text_box), omni_navigation_back_to_data_callback);

    return app;
}

// --- LIBERATION MEMOIRE ---
static void omni_app_free(OmniApp* app) {
    view_dispatcher_remove_view(app->view_dispatcher, OmniViewSubmenuMain);
    view_dispatcher_remove_view(app->view_dispatcher, OmniViewSubmenuNFC);
    view_dispatcher_remove_view(app->view_dispatcher, OmniViewSubmenuSubGhz);
    view_dispatcher_remove_view(app->view_dispatcher, OmniViewSubmenuData);
    view_dispatcher_remove_view(app->view_dispatcher, OmniViewPopupWait);
    view_dispatcher_remove_view(app->view_dispatcher, OmniViewTextBox);

    submenu_free(app->submenu_main);
    submenu_free(app->submenu_nfc);
    submenu_free(app->submenu_subghz);
    submenu_free(app->submenu_data);
    popup_free(app->popup);
    text_box_free(app->text_box);
    furi_string_free(app->report);
    view_dispatcher_free(app->view_dispatcher);

    free(app);
}

// --- MAIN ---
int32_t omnitool_app(void* p) {
    UNUSED(p);
    OmniApp* app = omni_app_alloc();

    app->gui = furi_record_open(RECORD_GUI);
    app->storage = furi_record_open(RECORD_STORAGE);
    app->dialogs = furi_record_open(RECORD_DIALOGS);

    view_dispatcher_attach_to_gui(app->view_dispatcher, app->gui, ViewDispatcherTypeFullscreen);

    view_dispatcher_switch_to_view(app->view_dispatcher, OmniViewSubmenuMain);
    view_dispatcher_run(app->view_dispatcher);

    omni_app_free(app);
    furi_record_close(RECORD_DIALOGS);
    furi_record_close(RECORD_STORAGE);
    furi_record_close(RECORD_GUI);

    return 0;
}
