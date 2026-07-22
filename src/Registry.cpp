#include "Registry.h"

#include <windows.h>

#include <QJsonArray>
#include <QSet>
#include <algorithm>
#include <vector>

namespace statelift {
namespace {

struct KeySpec {
    HKEY hive = nullptr;
    QString path;
};

bool parseSpec(const QString& spec, KeySpec* result, QString* error = nullptr) {
    const QString normalized = QString(spec).replace(QLatin1Char('/'), QLatin1Char('\\'));
    const int split = normalized.indexOf(QLatin1Char('\\'));
    const QString hive = split < 0 ? normalized : normalized.left(split);
    const QString path = split < 0 ? QString() : normalized.mid(split + 1);
    if (hive.compare(QStringLiteral("HKCU"), Qt::CaseInsensitive) != 0 || path.isEmpty() ||
        path.contains(QStringLiteral("..")) ||
        !path.startsWith(QStringLiteral("Software\\"), Qt::CaseInsensitive) ||
        path.count(QLatin1Char('\\')) < 1) {
        if (error) *error = QStringLiteral("Only explicit HKCU registry paths are supported: %1").arg(spec);
        return false;
    }
    static const QStringList blocked = {
        QStringLiteral("Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
        QStringLiteral("Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
        QStringLiteral("Software\\Microsoft\\Windows\\CurrentVersion\\Policies"),
        QStringLiteral("Software\\Classes"), QStringLiteral("Software\\Policies")
    };
    for (const QString& prefix : blocked) {
        if (path.compare(prefix, Qt::CaseInsensitive) == 0 ||
            path.startsWith(prefix + QLatin1Char('\\'), Qt::CaseInsensitive)) {
            if (error) *error = QStringLiteral("Security-sensitive registry paths cannot be migrated: %1").arg(spec);
            return false;
        }
    }
    result->hive = HKEY_CURRENT_USER;
    result->path = path;
    return true;
}

QString winError(LSTATUS status) {
    wchar_t* message = nullptr;
    const DWORD length = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, static_cast<DWORD>(status), 0, reinterpret_cast<wchar_t*>(&message), 0, nullptr);
    const QString result = length && message
        ? QString::fromWCharArray(message, static_cast<int>(length)).trimmed()
        : QStringLiteral("Windows error %1").arg(status);
    if (message) LocalFree(message);
    return result;
}

QString readString(HKEY key, const wchar_t* name) {
    DWORD type = 0;
    DWORD bytes = 0;
    if (RegQueryValueExW(key, name, nullptr, &type, nullptr, &bytes) != ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ) || bytes < sizeof(wchar_t)) {
        return {};
    }
    std::vector<wchar_t> buffer(bytes / sizeof(wchar_t) + 1, L'\0');
    if (RegQueryValueExW(key, name, nullptr, &type,
                         reinterpret_cast<BYTE*>(buffer.data()), &bytes) != ERROR_SUCCESS) {
        return {};
    }
    return QString::fromWCharArray(buffer.data()).trimmed();
}

struct SnapshotBudget {
    int nodes = 0;
    quint64 bytes = 0;
};

bool snapshotNode(HKEY key, QJsonObject* output, SnapshotBudget* budget,
                  int depth, QString* error) {
    if (++budget->nodes > 10000 || depth > 64) {
        if (error) *error = QStringLiteral("Registry snapshot exceeded its safety limits.");
        return false;
    }
    DWORD subkeyCount = 0, maxSubkey = 0, valueCount = 0, maxValueName = 0, maxValueData = 0;
    LSTATUS status = RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, &subkeyCount, &maxSubkey,
                                      nullptr, &valueCount, &maxValueName, &maxValueData,
                                      nullptr, nullptr);
    if (status != ERROR_SUCCESS) {
        if (error) *error = winError(status);
        return false;
    }

    QJsonArray values;
    std::vector<wchar_t> valueName(static_cast<size_t>(maxValueName) + 2, L'\0');
    std::vector<BYTE> valueData(static_cast<size_t>(maxValueData) + 2, 0);
    for (DWORD i = 0; i < valueCount; ++i) {
        DWORD nameLength = maxValueName + 1;
        DWORD dataLength = maxValueData + 1;
        DWORD type = 0;
        status = RegEnumValueW(key, i, valueName.data(), &nameLength, nullptr, &type,
                               valueData.data(), &dataLength);
        if (status != ERROR_SUCCESS) {
            if (error) *error = winError(status);
            return false;
        }
        budget->bytes += dataLength;
        if (budget->bytes > 64ULL * 1024ULL * 1024ULL) {
            if (error) *error = QStringLiteral("Registry snapshot is larger than 64 MiB.");
            return false;
        }
        const QByteArray raw(reinterpret_cast<const char*>(valueData.data()),
                             static_cast<int>(dataLength));
        values.append(QJsonObject{
            {QStringLiteral("name"), QString::fromWCharArray(valueName.data(), static_cast<int>(nameLength))},
            {QStringLiteral("type"), static_cast<qint64>(type)},
            {QStringLiteral("data"), QString::fromLatin1(raw.toBase64())}
        });
    }

    QJsonObject children;
    std::vector<wchar_t> subkeyName(static_cast<size_t>(maxSubkey) + 2, L'\0');
    for (DWORD i = 0; i < subkeyCount; ++i) {
        DWORD nameLength = maxSubkey + 1;
        status = RegEnumKeyExW(key, i, subkeyName.data(), &nameLength, nullptr, nullptr, nullptr, nullptr);
        if (status != ERROR_SUCCESS) {
            if (error) *error = winError(status);
            return false;
        }
        HKEY child = nullptr;
        status = RegOpenKeyExW(key, subkeyName.data(), 0, KEY_READ, &child);
        if (status != ERROR_SUCCESS) {
            if (error) *error = winError(status);
            return false;
        }
        QJsonObject childJson;
        const bool ok = snapshotNode(child, &childJson, budget, depth + 1, error);
        RegCloseKey(child);
        if (!ok) return false;
        children.insert(QString::fromWCharArray(subkeyName.data(), static_cast<int>(nameLength)), childJson);
    }
    output->insert(QStringLiteral("values"), values);
    output->insert(QStringLiteral("children"), children);
    return true;
}

bool applyNode(HKEY parent, const QString& path, const QJsonObject& object,
               int depth, QString* error) {
    if (depth > 64) {
        if (error) *error = QStringLiteral("Registry restore exceeded its depth limit.");
        return false;
    }
    HKEY key = nullptr;
    DWORD disposition = 0;
    LSTATUS status = RegCreateKeyExW(parent, reinterpret_cast<LPCWSTR>(path.utf16()), 0, nullptr, 0,
                                     KEY_READ | KEY_WRITE, nullptr, &key, &disposition);
    if (status != ERROR_SUCCESS) {
        if (error) *error = winError(status);
        return false;
    }

    const QJsonArray values = object.value(QStringLiteral("values")).toArray();
    for (const QJsonValue& item : values) {
        const QJsonObject value = item.toObject();
        const QString name = value.value(QStringLiteral("name")).toString();
        const DWORD type = static_cast<DWORD>(value.value(QStringLiteral("type")).toInteger());
        const QByteArray data = QByteArray::fromBase64(value.value(QStringLiteral("data")).toString().toLatin1());
        if (data.size() > 16 * 1024 * 1024) {
            RegCloseKey(key);
            if (error) *error = QStringLiteral("Registry value is larger than 16 MiB.");
            return false;
        }
        status = RegSetValueExW(key, reinterpret_cast<LPCWSTR>(name.utf16()), 0, type,
                                reinterpret_cast<const BYTE*>(data.constData()),
                                static_cast<DWORD>(data.size()));
        if (status != ERROR_SUCCESS) {
            RegCloseKey(key);
            if (error) *error = winError(status);
            return false;
        }
    }

    const QJsonObject children = object.value(QStringLiteral("children")).toObject();
    for (auto it = children.begin(); it != children.end(); ++it) {
        if (!applyNode(key, it.key(), it.value().toObject(), depth + 1, error)) {
            RegCloseKey(key);
            return false;
        }
    }
    RegCloseKey(key);
    return true;
}

void enumerateUninstall(HKEY hive, const wchar_t* path, REGSAM view,
                        QList<InstalledApp>* apps, QSet<QString>* seen) {
    HKEY uninstall = nullptr;
    if (RegOpenKeyExW(hive, path, 0, KEY_READ | view, &uninstall) != ERROR_SUCCESS) return;
    DWORD count = 0, maxName = 0;
    if (RegQueryInfoKeyW(uninstall, nullptr, nullptr, nullptr, &count, &maxName,
                         nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
        RegCloseKey(uninstall);
        return;
    }
    std::vector<wchar_t> name(static_cast<size_t>(maxName) + 2, L'\0');
    for (DWORD i = 0; i < count; ++i) {
        DWORD length = maxName + 1;
        if (RegEnumKeyExW(uninstall, i, name.data(), &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) continue;
        HKEY appKey = nullptr;
        if (RegOpenKeyExW(uninstall, name.data(), 0, KEY_READ | view, &appKey) != ERROR_SUCCESS) continue;
        InstalledApp app{readString(appKey, L"DisplayName"), readString(appKey, L"DisplayVersion"),
                         readString(appKey, L"Publisher")};
        RegCloseKey(appKey);
        if (app.displayName.isEmpty()) continue;
        const QString fingerprint = (app.displayName + QLatin1Char('\n') + app.version).toCaseFolded();
        if (!seen->contains(fingerprint)) {
            seen->insert(fingerprint);
            apps->append(app);
        }
    }
    RegCloseKey(uninstall);
}

} // namespace

QList<InstalledApp> Registry::installedApps(QString* error) {
    Q_UNUSED(error)
    constexpr auto path = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
    QList<InstalledApp> apps;
    QSet<QString> seen;
    enumerateUninstall(HKEY_CURRENT_USER, path, KEY_WOW64_64KEY, &apps, &seen);
    enumerateUninstall(HKEY_CURRENT_USER, path, KEY_WOW64_32KEY, &apps, &seen);
    enumerateUninstall(HKEY_LOCAL_MACHINE, path, KEY_WOW64_64KEY, &apps, &seen);
    enumerateUninstall(HKEY_LOCAL_MACHINE, path, KEY_WOW64_32KEY, &apps, &seen);
    std::sort(apps.begin(), apps.end(), [](const InstalledApp& a, const InstalledApp& b) {
        return a.displayName.compare(b.displayName, Qt::CaseInsensitive) < 0;
    });
    return apps;
}

bool Registry::exists(const QString& spec) {
    KeySpec parsed;
    if (!parseSpec(spec, &parsed)) return false;
    HKEY key = nullptr;
    const LSTATUS status = RegOpenKeyExW(parsed.hive, reinterpret_cast<LPCWSTR>(parsed.path.utf16()),
                                         0, KEY_READ, &key);
    if (status == ERROR_SUCCESS) RegCloseKey(key);
    return status == ERROR_SUCCESS;
}

QJsonObject Registry::snapshot(const QString& spec, QString* error) {
    KeySpec parsed;
    if (!parseSpec(spec, &parsed, error)) return {};
    HKEY key = nullptr;
    const LSTATUS status = RegOpenKeyExW(parsed.hive, reinterpret_cast<LPCWSTR>(parsed.path.utf16()),
                                         0, KEY_READ, &key);
    if (status == ERROR_FILE_NOT_FOUND) return QJsonObject{{QStringLiteral("exists"), false}};
    if (status != ERROR_SUCCESS) {
        if (error) *error = winError(status);
        return {};
    }
    QJsonObject result{{QStringLiteral("exists"), true}};
    SnapshotBudget budget;
    const bool ok = snapshotNode(key, &result, &budget, 0, error);
    RegCloseKey(key);
    return ok ? result : QJsonObject{};
}

bool Registry::apply(const QString& spec, const QJsonObject& snapshot, QString* error) {
    KeySpec parsed;
    if (!parseSpec(spec, &parsed, error)) return false;
    if (!snapshot.value(QStringLiteral("exists")).toBool()) {
        return removeTree(spec, error);
    }
    return applyNode(parsed.hive, parsed.path, snapshot, 0, error);
}

bool Registry::removeTree(const QString& spec, QString* error) {
    KeySpec parsed;
    if (!parseSpec(spec, &parsed, error)) return false;
    const LSTATUS status = RegDeleteTreeW(parsed.hive, reinterpret_cast<LPCWSTR>(parsed.path.utf16()));
    if (status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND) return true;
    if (error) *error = winError(status);
    return false;
}

} // namespace statelift
