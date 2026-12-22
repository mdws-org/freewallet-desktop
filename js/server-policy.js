/**
 * Which servers the wallet may use.
 *
 * Under the Tauri shell the page may only connect to the fixed list of https
 * origins in src-tauri/scripts/stage.mjs, so a custom host or a plain-http
 * server could never be reached. There the wallet always uses its built-in
 * servers: stored server settings are neither read nor written.
 *
 * Under NW.js (no Tauri host) server settings are stored and used as before.
 */

// True when only the built-in servers can be used.
function builtInServersOnly(){
    return typeof window !== 'undefined' && !!window && !!window.__TAURI_INTERNALS__;
}

// The server settings to use: the stored ones under NW.js, the defaults when
// nothing is stored or only the built-in servers can be used.
function loadServerInfo(storage, defaults){
    if(builtInServersOnly())
        return defaults;
    var stored = storage.getItem('serverInfo');
    return stored ? JSON.parse(stored) : defaults;
}

// Store server settings. Returns false, writing nothing, when only the
// built-in servers can be used.
function saveServerInfo(storage, info){
    if(builtInServersOnly())
        return false;
    storage.setItem('serverInfo', JSON.stringify(info));
    return true;
}
