const API_BASE = '';
const MAX_NUMBERS_IN_JSON = 1000;
let defaultParams = null;

async function saveFileWithDialog(blob, suggestedName, mode) {
    if ('showSaveFilePicker' in window) {
        try {
            const handle = await window.showSaveFilePicker({
                suggestedName,
                types: [{
                    description: mode === 'encrypt' ? 'Encrypted File' : 'Decrypted File',
                    accept: { 'application/octet-stream': mode === 'encrypt' ? ['.rc5enc', '.rsaenc'] : [] }
                }]
            });
            const writable = await handle.createWritable();
            await writable.write(blob);
            await writable.close();
            return { usedDialog: true, filename: suggestedName };
        } catch (err) {
            if (err.name !== 'AbortError') {
                console.warn('showSaveFilePicker error:', err);
            }
        }
    }

    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = suggestedName;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    return { usedDialog: false, filename: suggestedName };
}

document.addEventListener('DOMContentLoaded', () => {
    window.addEventListener('load', async () => {
        try {
            const response = await fetch(`${API_BASE}/health`);
            if (!response.ok) throw new Error('API недоступне');
            await loadDefaultParameters();
            hideAllLoaders();
        } catch (error) {
            const warningHTML = `
                <div class="connection-warning">
                    <h4>Увага: Проблеми з підключенням до сервера</h4>
                    <p>Не вдається підключитися до API за адресою <strong>${window.location.origin}</strong><br>
                    Переконайтесь, що FastAPI сервер запущено на порті 8000.</p>
                </div>
            `;
            document.querySelector('.content').insertAdjacentHTML('afterbegin', warningHTML);
        }
    });
});

function showScreen(screenId) {
    document.querySelectorAll('.screen').forEach(screen => screen.classList.remove('active'));
    document.getElementById(screenId).classList.add('active');
    hideAllLoaders();
    document.querySelectorAll('.results-box').forEach(box => box.innerHTML = '');
}

function showLoading(loadingId, show = true) {
    const loading = document.getElementById(loadingId);
    if (loading) loading.classList.toggle('active', show);
}

function hideAllLoaders() {
    ['loading1', 'loading2', 'loading3', 'loading-md5-string', 'loading-md5-file', 'loading-md5-integrity',
     'loading-rc5-encrypt', 'loading-rc5-decrypt', 'loading-rsa-keys', 'loading-rsa-encrypt', 'loading-rsa-decrypt',
     'loading-rc5-encrypt-lab4', 'loading-rc5-decrypt-lab4', 'loading-compare-speed'].forEach(id => {
        const loader = document.getElementById(id);
        if (loader) loader.classList.remove('active');
    });
}

function displayError(containerId, message) {
    const container = document.getElementById(containerId);
    container.innerHTML = `<div class="error-message"><h4>Помилка!</h4><p>${message}</p></div>`;
}

function highlightErrorField(fieldId) {
    const field = document.getElementById(fieldId);
    if (field) {
        field.classList.add('error');
        setTimeout(() => field.classList.remove('error'), 3000);
    }
}

function validateInput(value, min, max, name) {
    if (isNaN(value) || value === '') throw new Error(`${name} повинно бути числом`);
    if (!Number.isInteger(Number(value))) throw new Error(`${name} повинно бути цілим числом`);
    if (value < min) throw new Error(`${name} повинно бути не менше ${min}`);
    if (max !== null && value > max) throw new Error(`${name} повинно бути не більше ${max}`);
}

function updateFileName(labelId, files) {
    const label = document.getElementById(labelId);
    label.textContent = files.length > 0 ? `Вибрано: ${files[0].name}` : 'Вибрати файл...';
}

// ====================================================================
// LCG LOGIC (LAB 1)
// ====================================================================

function validateLCGParams(a, c, m, seed, sectionId) {
    validateInput(a, 1, null, 'Множник (a)');
    validateInput(c, 0, null, 'Приріст (c)');
    validateInput(m, 2, null, 'Модуль (m)');
    validateInput(seed, 0, null, 'Початкове значення (seed)');
    if (a >= m) {
        highlightErrorField(`a${sectionId}`);
        throw new Error('Множник (a) повинен бути менше модуля (m)');
    }
    if (seed >= m) {
        highlightErrorField(`seed${sectionId}`);
        throw new Error('Початкове значення (seed) повинно бути менше модуля (m)');
    }
}

async function loadDefaultParameters() {
    try {
        const response = await fetch(`${API_BASE}/api/lcg/default_parameters`);
        if (!response.ok) throw new Error('Не вдалося отримати стандартні параметри');
        defaultParams = await response.json();
        ['defaults1', 'defaults2', 'defaults3'].forEach(selectId => {
            const select = document.getElementById(selectId);
            Object.keys(defaultParams).forEach(key => {
                const option = document.createElement('option');
                option.value = key;
                option.textContent = defaultParams[key].description;
                select.appendChild(option);
            });
        });
    } catch (error) {
        console.error('Error loading default parameters:', error);
    }
}

function applyDefaultParams(labId, sectionId = '1') {
    const select = document.getElementById(`defaults${sectionId}`);
    const selected = select.value;
    if (selected && defaultParams[selected]) {
        const params = defaultParams[selected];
        document.getElementById(`a${sectionId}`).value = params.a;
        document.getElementById(`c${sectionId}`).value = params.c;
        document.getElementById(`m${sectionId}`).value = params.m;
        document.getElementById(`seed${sectionId}`).value = params.seed;
    }
}

async function generateNumbers() {
    const a = parseInt(document.getElementById('a1').value);
    const c = parseInt(document.getElementById('c1').value);
    const m = parseInt(document.getElementById('m1').value);
    const seed = parseInt(document.getElementById('seed1').value);
    const count = parseInt(document.getElementById('count1').value);

    try {
        validateLCGParams(a, c, m, seed, 1);
        validateInput(count, 1, null, 'Кількість чисел');
        showLoading('loading1', true);

        const response = await fetch(`${API_BASE}/api/lcg/generate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ a, c, m, seed, count, num_pairs: 1000 })
        });
        if (!response.ok) {
            const errorData = await response.json();
            throw new Error(errorData.detail || 'Помилка сервера');
        }

        const data = await response.json();
        let numbersDisplayHtml = '';
        let successMessage = '';

        if (data.note) {
            numbersDisplayHtml = `
                <div class="success-message">
                    <h4>Генерація завершена. Обмеження відображення!</h4>
                    <p>${data.note}</p>
                    <p style="margin-top: 15px;">
                        <a href="${API_BASE}${data.download_link}" class="action-btn" 
                           style="display: inline-block; text-decoration: none;">
                            Завантажити всі ${data.statistics.count} чисел (.txt)
                        </a>
                    </p>
                </div>
                <h4 style="margin-top: 25px; margin-bottom: 15px; text-align: center; color: #495057;">
                    Перше та останнє число:
                </h4>
                <div class="numbers-display">
                    1: ${data.statistics.first}<br>...<br>${data.statistics.count}: ${data.statistics.last}
                </div>
            `;
            successMessage = `Генерація ${data.statistics.count} чисел успішна.`;
        } else {
            numbersDisplayHtml = `
                <h4 style="margin-top: 25px; margin-bottom: 15px; text-align: center; color: #495057;">
                    Згенеровані числа:
                </h4>
                <div class="numbers-display">
                    ${data.numbers.map((num, index) => `${index + 1}: ${num}`).join('<br>')}
                </div>
            `;
            successMessage = `Згенеровано ${data.statistics.count} псевдовипадкових чисел.`;
        }

        document.getElementById('results1').innerHTML = `
            <div class="success-message">
                <h4>Генерація завершена успішно!</h4>
                <p>${successMessage}</p>
            </div>
            <div class="results">
                <h3>Результати генерації</h3>
                <div class="result-item">
                    <span class="result-label">Кількість згенерованих чисел:</span>
                    <span class="result-value">${data.statistics.count}</span>
                </div>
                <div class="result-item">
                    <span class="result-label">Мінімальне значення:</span>
                    <span class="result-value">${data.statistics.min_value}</span>
                </div>
                <div class="result-item">
                    <span class="result-label">Максимальне значення:</span>
                    <span class="result-value">${data.statistics.max_value}</span>
                </div>
                ${numbersDisplayHtml}
            </div>
        `;
    } catch (error) {
        displayError('results1', error.message);
    } finally {
        showLoading('loading1', false);
    }
}

async function analyzePeriod() {
    const a = parseInt(document.getElementById('a2').value);
    const c = parseInt(document.getElementById('c2').value);
    const m = parseInt(document.getElementById('m2').value);
    const seed = parseInt(document.getElementById('seed2').value);

    try {
        validateLCGParams(a, c, m, seed, 2);
        showLoading('loading2', true);

        const response = await fetch(`${API_BASE}/api/lcg/analyze_period`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ a, c, m, seed, count: 20, num_pairs: 1000 })
        });
        if (!response.ok) {
            const errorData = await response.json();
            throw new Error(errorData.detail || 'Помилка сервера');
        }
        const data = await response.json();

        let qualityClass = (data.quality_assessment === 'оптимальна') ? 'status-optimal' :
                          (data.quality_assessment === 'прийнятна') ? 'status-acceptable' : 'status-poor';
        let cryptoClass = data.crypto_analysis.suitable ? 'status-acceptable' : 'status-poor';

        document.getElementById('results2').innerHTML = `
            <div class="success-message">
                <h4>Аналіз періоду завершено!</h4>
                <p>Виконано ${data.iterations} ітерацій</p>
            </div>
            <div class="results">
                <h3>Результати аналізу періоду</h3>
                <div class="result-item">
                    <span class="result-label">Знайдений період:</span>
                    <span class="result-value">${data.period || 'Не визначено'}</span>
                </div>
                <div class="result-item">
                    <span class="result-label">Максимальний можливий період:</span>
                    <span class="result-value">${data.max_possible_period}</span>
                </div>
                <div class="result-item">
                    <span class="result-label">Відсоток від максимуму:</span>
                    <span class="result-value">${data.period_percentage.toFixed(2)}%</span>
                </div>
                <div class="result-item">
                    <span class="result-label">Якість параметрів:</span>
                    <span class="result-value">
                        <span class="status-indicator ${qualityClass}">${data.quality_assessment}</span>
                    </span>
                </div>
                <div class="result-item">
                    <span class="result-label">Придатність для криптографії:</span>
                    <span class="result-value">
                        <span class="status-indicator ${cryptoClass}">
                            ${data.crypto_analysis.suitable ? 'Обмежено придатний' : 'Не придатний'}
                        </span>
                    </span>
                </div>
                <div class="result-item">
                    <span class="result-label">Причина оцінки:</span>
                    <span class="result-value">${data.crypto_analysis.reason}</span>
                </div>
            </div>
        `;
    } catch (error) {
        displayError('results2', error.message);
    } finally {
        showLoading('loading2', false);
    }
}

async function estimatePi() {
    const a = parseInt(document.getElementById('a3').value);
    const c = parseInt(document.getElementById('c3').value);
    const m = parseInt(document.getElementById('m3').value);
    const seed = parseInt(document.getElementById('seed3').value);
    const numPairs = parseInt(document.getElementById('pairs3').value);

    try {
        validateLCGParams(a, c, m, seed, 3);
        validateInput(numPairs, 100, 100000, 'Кількість пар');
        showLoading('loading3', true);

        const response = await fetch(`${API_BASE}/api/lcg/estimate_pi`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ a, c, m, seed, count: 20, num_pairs: numPairs })
        });
        if (!response.ok) {
            const errorData = await response.json();
            throw new Error(errorData.detail || 'Помилка сервера');
        }
        const data = await response.json();

        let qualityClass = (data.quality_assessment === 'відмінна') ? 'status-optimal' :
                          (data.quality_assessment === 'хороша' || data.quality_assessment === 'прийнятна') ?
                          'status-acceptable' : 'status-poor';
        const betterGenerator = data.comparison.better_generator === 'lcg' ?
                               'LCG Генератор' : 'Системний генератор';

        document.getElementById('results3').innerHTML = `
            <div class="success-message">
                <h4>Оцінка числа π завершена!</h4>
                <p>Проаналізовано ${data.test_parameters.num_pairs} пар чисел</p>
            </div>
            <div class="results">
                <h3>Порівняння методів оцінки π</h3>
                <div class="comparison-grid">
                    <div class="comparison-card">
                        <h4>LCG Генератор</h4>
                        <div class="result-item">
                            <span class="result-label">Оцінка π:</span>
                            <span class="result-value">${data.lcg.pi_estimate.toFixed(6)}</span>
                        </div>
                        <div class="result-item">
                            <span class="result-label">Абсолютна похибка:</span>
                            <span class="result-value">${data.lcg.error.toFixed(6)}</span>
                        </div>
                    </div>
                    <div class="comparison-card">
                        <h4>Системний генератор</h4>
                        <div class="result-item">
                            <span class="result-label">Оцінка π:</span>
                            <span class="result-value">${data.system.pi_estimate.toFixed(6)}</span>
                        </div>
                        <div class="result-item">
                            <span class="result-label">Абсолютна похибка:</span>
                            <span class="result-value">${data.system.error.toFixed(6)}</span>
                        </div>
                    </div>
                </div>
                <div class="result-item" style="background: #e3f2fd; font-size: 1.1em; font-weight: bold; border-left-color: #1976d2;">
                    <span class="result-label">Справжнє значення π:</span>
                    <span class="result-value">${data.true_pi.toFixed(6)}</span>
                </div>
                <div class="result-item">
                    <span class="result-label">Кращий результат:</span>
                    <span class="result-value">${betterGenerator}</span>
                </div>
                <div class="result-item">
                    <span class="result-label">Якість LCG генератора:</span>
                    <span class="result-value">
                        <span class="status-indicator ${qualityClass}">${data.quality_assessment}</span>
                    </span>
                </div>
            </div>
        `;
    } catch (error) {
        displayError('results3', error.message);
    } finally {
        showLoading('loading3', false);
    }
}

// ====================================================================
// MD5 LOGIC (LAB 2)
// ====================================================================

function createHashDownloadButton(hash, filename, containerId) {
    const fileContent = `${hash} *${filename}`;
    const outputFilename = `${filename}.md5`;
    const url = 'data:text/plain;charset=utf-8,' + encodeURIComponent(fileContent);

    document.getElementById(containerId).innerHTML = `
        <div class="success-message">
            <h4>Хешування завершено!</h4>
            <p>Хеш файлу '${filename}' успішно обчислено.</p>
        </div>
        <div class="results">
            <div class="result-item" style="border-left-color: #764ba2;">
                <span class="result-label">MD5 Хеш:</span>
                <span class="result-value hash-value">${hash}</span>
            </div>
            <a href="${url}" download="${outputFilename}" class="action-btn"
               style="text-decoration: none; background: #4caf50; display: inline-block; padding: 15px 30px;">
                Завантажити хеш (.md5)
            </a>
        </div>
    `;
}

async function hashString() {
    const text = document.getElementById('md5_text').value;
    const resultId = 'results_string';
    const loadingId = 'loading-md5-string';

    showLoading(loadingId, true);
    document.getElementById(resultId).innerHTML = '';

    try {
        const formData = new FormData();
        formData.append('text', text);
        const response = await fetch(`${API_BASE}/api/lab2/hash_string`, {
            method: 'POST',
            body: formData
        });
        const data = await response.json();
        showLoading(loadingId, false);

        if (response.ok) {
            document.getElementById(resultId).innerHTML = `
                <div class="success-message">
                    <h4>Хешування завершено!</h4>
                    <p>${data.message}</p>
                </div>
                <div class="results">
                    <div class="result-item" style="border-left-color: #764ba2;">
                        <span class="result-label">MD5 Хеш:</span>
                        <span class="result-value hash-value">${data.hash}</span>
                    </div>
                    <button class="action-btn" style="margin-top: 20px; background: #4caf50;" 
                            onclick="createHashDownloadButton('${data.hash}', 'string', 'results_string')">
                        Зберегти хеш у файл (.txt)
                    </button>
                </div>
            `;
        } else {
            displayError(resultId, data.detail || 'Помилка хешування рядка');
        }
    } catch (error) {
        showLoading(loadingId, false);
        displayError(resultId, `Помилка мережі/сервера: ${error.message}`);
    }
}

async function hashFile() {
    const fileInput = document.getElementById('md5_file');
    const resultId = 'results_file';
    const loadingId = 'loading-md5-file';

    if (fileInput.files.length === 0) {
        return displayError(resultId, "Будь ласка, виберіть файл.");
    }

    showLoading(loadingId, true);
    document.getElementById(resultId).innerHTML = '';

    try {
        const file = fileInput.files[0];
        const formData = new FormData();
        formData.append('file', file);
        const response = await fetch(`${API_BASE}/api/lab2/hash_file`, {
            method: 'POST',
            body: formData
        });
        const data = await response.json();
        showLoading(loadingId, false);

        if (response.ok) {
            createHashDownloadButton(data.hash, file.name, resultId);
        } else {
            displayError(resultId, data.detail || 'Помилка хешування файлу');
        }
    } catch (error) {
        showLoading(loadingId, false);
        displayError(resultId, `Помилка мережі/сервера: ${error.message}`);
    }
}

async function checkIntegrity() {
    const fileInput = document.getElementById('integrity_file');
    const expectedHash = document.getElementById('expected_hash').value.trim();
    const resultId = 'results_integrity';
    const loadingId = 'loading-md5-integrity';

    if (fileInput.files.length === 0) {
        return displayError(resultId, "Будь ласка, виберіть файл для перевірки.");
    }
    if (!expectedHash || expectedHash.length !== 32 || !/^[0-9a-fA-F]{32}$/.test(expectedHash)) {
        highlightErrorField('expected_hash');
        return displayError(resultId, "Некоректний формат хешу. Потрібно 32 шістнадцяткових символи.");
    }

    showLoading(loadingId, true);
    document.getElementById(resultId).innerHTML = '';

    try {
        const formData = new FormData();
        formData.append('file', fileInput.files[0]);
        formData.append('expected_hash', expectedHash);
        const response = await fetch(`${API_BASE}/api/lab2/check_integrity`, {
            method: 'POST',
            body: formData
        });
        const data = await response.json();
        showLoading(loadingId, false);

        if (response.ok) {
            const statusClass = data.message.includes('Так') ? 'status-optimal' : 'status-poor';
            document.getElementById(resultId).innerHTML = `
                <div class="success-message">
                    <p class="${statusClass}">${data.message}</p>
                </div>
                <div class="results">
                    <div class="result-item" style="border-left-color: #764ba2;">
                        <span class="result-label">Фактичний MD5:</span>
                        <span class="result-value hash-value">${data.hash}</span>
                    </div>
                </div>
            `;
        } else {
            displayError(resultId, data.detail || 'Помилка перевірки цілісності');
        }
    } catch (error) {
        showLoading(loadingId, false);
        displayError(resultId, `Помилка мережі/сервера: ${error.message}`);
    }
}

// ====================================================================
// RC5 LOGIC (LAB 3 & LAB 4)
// ====================================================================

async function processRC5(mode, labId = 'lab3') {
    const keyLengthId = labId === 'lab4' ? 'rc5_key_length_lab4' : 'rc5_key_length';
    const passwordId = labId === 'lab4' ? 'rc5_password_lab4' : 'rc5_password';
    const seedId = labId === 'lab4' ? 'rc5_seed_lab4' : 'rc5_seed';
    const fileInputId = mode === 'encrypt' ?
        (labId === 'lab4' ? 'rc5_encrypt_file_lab4' : 'rc5_encrypt_file') :
        (labId === 'lab4' ? 'rc5_decrypt_file_lab4' : 'rc5_decrypt_file');
    const resultId = mode === 'encrypt' ?
        (labId === 'lab4' ? 'results_rc5_encrypt_lab4' : 'results_rc5_encrypt') :
        (labId === 'lab4' ? 'results_rc5_decrypt_lab4' : 'results_rc5_decrypt');
    const loadingId = mode === 'encrypt' ?
        (labId === 'lab4' ? 'loading-rc5-encrypt-lab4' : 'loading-rc5-encrypt') :
        (labId === 'lab4' ? 'loading-rc5-decrypt-lab4' : 'loading-rc5-decrypt');
    const apiPrefix = labId === 'lab4' ? '/api/lab4' : '/api/lab3';

    const keyLength = parseInt(document.getElementById(keyLengthId).value);
    const passwordPhrase = document.getElementById(passwordId).value;
    const lcgSeed = parseInt(document.getElementById(seedId).value);

    const fileInput = document.getElementById(fileInputId);
    if (fileInput.files.length === 0) {
        return displayError(resultId, `Виберіть файл для ${mode === 'encrypt' ? 'шифрування' : 'дешифрування'}.`);
    }
    if (!passwordPhrase) {
        highlightErrorField(passwordId);
        return displayError(resultId, 'Введіть парольну фразу.');
    }
    try {
        validateInput(lcgSeed, 1, null, 'LCG Seed');
    } catch (e) {
        highlightErrorField(seedId);
        return displayError(resultId, e.message);
    }

    showLoading(loadingId, true);
    document.getElementById(resultId).innerHTML = '';

    try {
        const file = fileInput.files[0];
        const formData = new FormData();
        formData.append('file', file);
        formData.append('key_length', keyLength);
        formData.append('password_phrase', passwordPhrase);
        formData.append('lcg_seed', lcgSeed);

        const response = await fetch(`${API_BASE}${apiPrefix}/${mode}`, {
            method: 'POST',
            body: formData
        });
        const blob = await response.blob();
        showLoading(loadingId, false);

        if (!response.ok) {
            const txt = await blob.text();
            let err;
            try {
                err = JSON.parse(txt);
            } catch {
                err = { detail: txt };
            }
            return displayError(resultId, err.detail || `Помилка ${mode === 'encrypt' ? 'шифрування' : 'дешифрування'}`);
        }

        const orig = file.name;
        const newName = mode === 'encrypt'
            ? orig.replace(/\.[^/.]+$/, '') + '.rc5enc'
            : orig.replace(/\.rc5enc$/i, '') || orig;

        const { usedDialog, filename } = await saveFileWithDialog(blob, newName, mode);

        const msg = mode === 'encrypt' ? 'Файл зашифровано' : 'Файл дешифровано';
        document.getElementById(resultId).innerHTML = `
            <div class="success-message">
                <h4>Операція завершена!</h4>
                <p>${msg}!</p>
            </div>
            <div class="results">
                <p style="color:#2e7d32;font-weight:600;">
                    ${usedDialog
                        ? `Файл збережено: <strong>${filename}</strong>`
                        : `Завантаження: <strong>${filename}</strong>`
                    }
                </p>
                ${!usedDialog ? `
                <p style="margin-top:10px;font-size:0.9em;color:#d32f2f;">
                    <strong>Увага:</strong> Ваш браузер не підтримує вибір папки.<br>
                    Файл збережено у папку <strong>Завантаження</strong>.
                </p>
                ` : ''}
            </div>
        `;

    } catch (err) {
        showLoading(loadingId, false);
        displayError(resultId, `Помилка: ${err.message}`);
    }
}

// ====================================================================
// RSA LOGIC (LAB 4)
// ====================================================================

// Додаємо підтримку .rsaenc у діалог збереження
async function saveFileWithDialog(blob, suggestedName, mode) {
    const isRSA = mode === 'rsa_encrypt' || mode === 'rsa_decrypt';
    if ('showSaveFilePicker' in window) {
        try {
            const handle = await window.showSaveFilePicker({
                suggestedName,
                types: [{
                    description: mode.includes('encrypt') ? 'Encrypted File' : 'Decrypted File',
                    accept: {
                        'application/octet-stream': isRSA
                            ? (mode === 'rsa_encrypt' ? ['.rsaenc'] : [])
                            : (mode === 'encrypt' ? ['.rc5enc', '.rsaenc'] : [])
                    }
                }]
            });
            const writable = await handle.createWritable();
            await writable.write(blob);
            await writable.close();
            return { usedDialog: true, filename: suggestedName };
        } catch (err) {
            if (err.name !== 'AbortError') console.warn('showSaveFilePicker error:', err);
        }
    }

    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = suggestedName;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    return { usedDialog: false, filename: suggestedName };
}

// Додаємо нові loading ID в hideAllLoaders
function hideAllLoaders() {
    [
        'loading1', 'loading2', 'loading3',
        'loading-md5-string', 'loading-md5-file', 'loading-md5-integrity',
        'loading-rc5-encrypt', 'loading-rc5-decrypt',
        'loading-rsa-keys', 'loading-rsa-encrypt', 'loading-rsa-decrypt',
        'loading-rsa-string-encrypt', 'loading-rsa-string-decrypt',
        'loading-rc5-encrypt-lab4', 'loading-rc5-decrypt-lab4',
        'loading-compare-speed'
    ].forEach(id => {
        const loader = document.getElementById(id);
        if (loader) loader.classList.remove('active');
    });
}

// Генерація ключів RSA
async function generateRSAKeys() {
    const bits = 2048; // можна зробити вибір: 2048 / 3072 / 4096
    const password = document.getElementById('rsa_private_password')?.value || null;

    showLoading('loading-rsa-keys', true);
    document.getElementById('results_rsa_keys').innerHTML = '';

    try {
        const formData = new FormData();
        formData.append('bits', bits);
        if (password) formData.append('password', password);

        const response = await fetch(`${API_BASE}/rsa/generate_keys`, {
            method: 'POST',
            body: formData
        });

        const data = await response.json();
        showLoading('loading-rsa-keys', false);

        if (response.ok) {
            document.getElementById('results_rsa_keys').innerHTML = `
                <div class="success-message">
                    <h4>Ключі RSA успішно згенеровано!</h4>
                    <p>Публічний та приватний ключі збережено на сервері в папці <code>uploads/</code></p>
                    <p><strong>Приватний ключ захищений паролем:</strong> ${password ? 'Так' : 'Ні (без пароля)'}</p>
                </div>
            `;
        } else {
            displayError('results_rsa_keys', data.detail || 'Помилка генерації ключів');
        }
    } catch (err) {
        showLoading('loading-rsa-keys', false);
        displayError('results_rsa_keys', `Помилка: ${err.message}`);
    }
}

// Універсальна функція для RSA шифрування/дешифрування файлів
async function processRSA(mode) {
    const fileInput = document.getElementById(mode === 'encrypt' ? 'rsa_encrypt_file' : 'rsa_decrypt_file');
    const resultId = mode === 'encrypt' ? 'results_rsa_encrypt' : 'results_rsa_decrypt';
    const loadingId = mode === 'encrypt' ? 'loading-rsa-encrypt' : 'loading-rsa-decrypt';

    if (fileInput.files.length === 0) {
        return displayError(resultId, 'Виберіть файл');
    }

    const password = mode === 'decrypt' ? document.getElementById('rsa_private_password_decrypt')?.value || null : null;

    showLoading(loadingId, true);
    document.getElementById(resultId).innerHTML = '';

    try {
        const formData = new FormData();
        formData.append('file', fileInput.files[0]);
        if (password) formData.append('password', password);

        const endpoint = mode === 'encrypt' ? '/rsa/encrypt_file' : '/rsa/decrypt_file';
        const response = await fetch(`${API_BASE}${endpoint}`, {
            method: 'POST',
            body: formData
        });

        const blob = await response.blob();
        showLoading(loadingId, false);

        if (!response.ok) {
            const txt = await blob.text();
            let err;
            try { err = JSON.parse(txt); } catch { err = { detail: txt }; }
            return displayError(resultId, err.detail || 'Помилка операції');
        }

        const origName = fileInput.files[0].name;
        const newName = mode === 'encrypt'
            ? origName.split('.').slice(0, -1).join('.') + '.rsaenc'
            : origName.replace(/\.rsaenc$/i, '') || origName;

        const { usedDialog, filename } = await saveFileWithDialog(blob, newName, `rsa_${mode}`);

        const action = mode === 'encrypt' ? 'зашифрований' : 'дешифрований';
        document.getElementById(resultId).innerHTML = `
            <div class="success-message">
                <h4>Файл успішно ${action}!</h4>
                <p>${usedDialog ? `Збережено як: <strong>${filename}</strong>` : `Завантажено: <strong>${filename}</strong>`}</p>
                ${!usedDialog ? `<p style="color:#d32f2f;font-size:0.9em;">Браузер не підтримує вибір папки → файл у "Завантаженнях"</p>` : ''}
            </div>
        `;
    } catch (err) {
        showLoading(loadingId, false);
        displayError(resultId, err.message);
    }
}

// Додатково: шифрування/дешифрування рядка (опціонально)
async function encryptRSAString() {
    const text = document.getElementById('rsa_string_text').value.trim();
    if (!text) return displayError('results_rsa_string', 'Введіть текст');

    showLoading('loading-rsa-string-encrypt', true);
    const formData = new FormData();
    formData.append('text', text);

    const response = await fetch(`${API_BASE}/rsa/encrypt_string`, { method: 'POST', body: formData });
    const data = await response.json();
    showLoading('loading-rsa-string-encrypt', false);

    if (response.ok) {
        document.getElementById('results_rsa_string').innerHTML = `
            <div class="success-message"><h4>Рядок зашифровано!</h4></div>
            <div class="results">
                <div class="result-item"><span class="result-label">Base64:</span><br>
                    <textarea readonly style="width:100%;height:120px;font-family:monospace;">${data.message.split('\n\n')[1]}</textarea>
                </div>
            </div>
        `;
    } else {
        displayError('results_rsa_string', data.detail);
    }
}

// Показ імені вибраного файлу
document.getElementById('rsa_encrypt_file').addEventListener('change', function() {
    document.getElementById('rsa_encrypt_file_label').textContent =
        this.files[0] ? this.files[0].name : 'Вибрати файл...';
});

document.getElementById('rsa_decrypt_file').addEventListener('change', function() {
    document.getElementById('rsa_decrypt_file_label').textContent =
        this.files[0] ? this.files[0].name : 'Вибрати файл...';
});

// ====================================================================
// DSS (DSA) LOGIC — Лабораторна №5
// ====================================================================

async function generateDSAKeys() {
    const keySize = document.getElementById('dss_key_size').value;
    const password = document.getElementById('dss_password').value || null;

    showLoading('loading-dss-keys', true);
    document.getElementById('results_dss_keys').innerHTML = '';

    try {
        const formData = new FormData();
        formData.append('key_size', keySize);
        if (password) formData.append('password', password);

        const response = await fetch(`${API_BASE}/dss/generate-keys`, {
            method: 'POST',
            body: formData
        });

        const data = await response.json();
        showLoading('loading-dss-keys', false);

        if (response.ok) {
            document.getElementById('results_dss_keys').innerHTML = `
                <div class="success-message">
                    <h4>Ключі DSA успішно згенеровано!</h4>
                    <p>Розмір ключа: <strong>${keySize} біт</strong></p>
                    <p>Приватний ключ: <strong>${data.details.protected ? 'Захищений паролем' : 'Без пароля'}</strong></p>
                    <div style="margin-top: 15px;">
                        <a href="${API_BASE}/dss/keys/private" target="_blank" class="action-btn" style="background:#1976d2; margin-right:10px;">
                            Завантажити приватний ключ
                        </a>
                        <a href="${API_BASE}/dss/keys/public" target="_blank" class="action-btn" style="background:#388e3c;">
                            Завантажити публічний ключ
                        </a>
                    </div>
                </div>
            `;
        } else {
            displayError('results_dss_keys', data.detail || 'Помилка генерації ключів');
        }
    } catch (err) {
        showLoading('loading-dss-keys', false);
        displayError('results_dss_keys', `Помилка: ${err.message}`);
    }
}

async function signStringDSA() {
    const message = document.getElementById('dss_message').value.trim();
    const password = document.getElementById('dss_sign_password').value || null;

    if (!message) {
        highlightErrorField('dss_message');
        return displayError('results_dss_string', 'Введіть текст для підпису');
    }

    showLoading('loading-dss-string', true);
    document.getElementById('results_dss_string').innerHTML = '';

    try {
        const formData = new FormData();
        formData.append('message', message);
        if (password) formData.append('password', password);

        const response = await fetch(`${API_BASE}/dss/sign/string`, {
            method: 'POST',
            body: formData
        });

        const data = await response.json();
        showLoading('loading-dss-string', false);

        if (response.ok) {
            document.getElementById('results_dss_string').innerHTML = `
                <div class="success-message">
                    <h4>Рядок підписано!</h4>
                    <p>Хеш (SHA-256): <code style="font-size:0.9em;">${data.hash_sha256}</code></p>
                </div>
                <div class="results">
                    <div class="result-item" style="border-left-color:#7b1fa2;">
                        <span class="result-label">Підпис (hex):</span>
                        <textarea readonly style="width:100%; height:120px; font-family:monospace; background:#f5f5f5;">${data.signature_hex}</textarea>
                    </div>
                    <button class="action-btn" style="background:#4caf50; margin-top:10px;"
                            onclick="downloadText('${data.signature_hex}', 'signature.hex')">
                        Завантажити підпис (.hex)
                    </button>
                </div>
            `;
        } else {
            displayError('results_dss_string', data.detail || 'Помилка підпису');
        }
    } catch (err) {
        showLoading('loading-dss-string', false);
        displayError('results_dss_string', `Помилка: ${err.message}`);
    }
}

async function signFileDSA() {
    const fileInput = document.getElementById('dss_file_sign');
    const password = document.getElementById('dss_file_password').value || null;

    if (fileInput.files.length === 0) {
        return displayError('results_dss_file', 'Виберіть файл для підпису');
    }

    showLoading('loading-dss-file', true);
    document.getElementById('results_dss_file').innerHTML = '';

    try {
        const formData = new FormData();
        formData.append('file', fileInput.files[0]);
        if (password) formData.append('password', password);

        const response = await fetch(`${API_BASE}/dss/sign/file`, {
            method: 'POST',
            body: formData
        });

        if (response.ok) {
            const blob = await response.blob();
            showLoading('loading-dss-file', false);

            const origName = fileInput.files[0].name;
            const sigName = origName + '.sig.hex';

            const { filename } = await saveFileWithDialog(blob, sigName, 'sign');
            document.getElementById('results_dss_file').innerHTML = `
                <div class="success-message">
                    <h4>Файл підписано!</h4>
                    <p>Підпис збережено: <strong>${filename}</strong></p>
                </div>
            `;
        } else {
            const err = await response.json();
            showLoading('loading-dss-file', false);
            displayError('results_dss_file', err.detail || 'Помилка підпису файлу');
        }
    } catch (err) {
        showLoading('loading-dss-file', false);
        displayError('results_dss_file', `Помилка: ${err.message}`);
    }
}

async function verifyStringDSA() {
    const message = document.getElementById('dss_verify_message').value.trim();
    const signatureHex = document.getElementById('dss_verify_hex').value.trim();

    if (!message || !signatureHex) {
        return displayError('results_dss_verify_string', 'Заповніть обидва поля');
    }

    showLoading('loading-dss-verify-string', true);
    document.getElementById('results_dss_verify_string').innerHTML = '';

    try {
        const formData = new FormData();
        formData.append('message', message);
        formData.append('signature_hex', signatureHex);

        const response = await fetch(`${API_BASE}/dss/verify/string`, {
            method: 'POST',
            body: formData
        });

        const data = await response.json();
        showLoading('loading-dss-verify-string', false);

        const isValid = response.ok && data.status === 'valid';
        document.getElementById('results_dss_verify_string').innerHTML = `
            <div class="success-message ${isValid ? '' : 'error'}">
                <h4>${isValid ? 'Підпис ПРАВИЛЬНИЙ!' : 'Підпис НЕВІРНИЙ!'}</h4>
                <p>${data.result || data.detail}</p>
            </div>
        `;
    } catch (err) {
        showLoading('loading-dss-verify-string', false);
        displayError('results_dss_verify_string', `Помилка: ${err.message}`);
    }
}

async function verifyFileDSA() {
    const fileInput = document.getElementById('dss_verify_file');
    const sigInput = document.getElementById('dss_verify_sig');

    if (fileInput.files.length === 0 || sigInput.files.length === 0) {
        return displayError('results_dss_verify_file', 'Виберіть файл та підпис');
    }

    showLoading('loading-dss-verify-file', true);
    document.getElementById('results_dss_verify_file').innerHTML = '';

    try {
        const formData = new FormData();
        formData.append('file', fileInput.files[0]);
        formData.append('signature_file', sigInput.files[0]);

        const response = await fetch(`${API_BASE}/dss/verify/file`, {
            method: 'POST',
            body: formData
        });

        const data = await response.json();
        showLoading('loading-dss-verify-file', false);

        const isValid = response.ok && data.status === 'valid';
        document.getElementById('results_dss_verify_file').innerHTML = `
            <div class="success-message ${isValid ? '' : 'error'}">
                <h4>${isValid ? 'Підпис ПРАВИЛЬНИЙ!' : 'Підпис НЕВІРНИЙ!'}</h4>
                <p>${data.result || data.detail}</p>
            </div>
        `;
    } catch (err) {
        showLoading('loading-dss-verify-file', false);
        displayError('results_dss_verify_file', `Помилка: ${err.message}`);
    }
}

// Допоміжна функція для завантаження тексту
function downloadText(content, filename) {
    const blob = new Blob([content], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
}

// Оновлення назв файлів для підпису/перевірки
document.getElementById('dss_file_sign').addEventListener('change', function() {
    updateFileName('dss_file_sign_label', this.files);
});
document.getElementById('dss_verify_file').addEventListener('change', function() {
    updateFileName('dss_verify_file_label', this.files);
});
document.getElementById('dss_verify_sig').addEventListener('change', function() {
    updateFileName('dss_verify_sig_label', this.files);
});
