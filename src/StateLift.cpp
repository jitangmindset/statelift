#include "StateLift.h"

#include "Registry.h"
#include "StatePack.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QProcess>
#include <QProcessEnvironment>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSet>
#include <QSysInfo>
#include <QUuid>

namespace statelift {
namespace {

constexpr qint64 MaxSettingsFileBytes = 64LL * 1024LL * 1024LL;

QString normalizedPath(const QString& value) {
    return QDir::cleanPath(QDir::fromNativeSeparators(value));
}

bool isWithin(const QString& child, const QString& parent) {
    const QString cleanChild = normalizedPath(QFileInfo(child).absoluteFilePath());
    const QString cleanParent = normalizedPath(QFileInfo(parent).absoluteFilePath());
    return cleanChild.compare(cleanParent, Qt::CaseInsensitive) == 0 ||
           cleanChild.startsWith(cleanParent + QLatin1Char('/'), Qt::CaseInsensitive);
}

bool wildcardMatch(const QString& value, const QString& pattern) {
    QString expression;
    expression.reserve(pattern.size() * 2);
    for (int i = 0; i < pattern.size(); ++i) {
        const QChar ch = pattern.at(i);
        if (ch == QLatin1Char('*')) {
            if (i + 1 < pattern.size() && pattern.at(i + 1) == QLatin1Char('*')) {
                expression += QStringLiteral(".*");
                ++i;
            } else {
                expression += QStringLiteral("[^/]*");
            }
        } else if (ch == QLatin1Char('?')) {
            expression += QLatin1Char('.');
        } else {
            expression += QRegularExpression::escape(QString(ch));
        }
    }
    return QRegularExpression(QStringLiteral("^(?:%1)$").arg(expression),
                              QRegularExpression::CaseInsensitiveOption)
        .match(QDir::fromNativeSeparators(value)).hasMatch();
}

bool matchesAny(const QString& relative, const QStringList& patterns) {
    for (const QString& pattern : patterns) {
        if (wildcardMatch(relative, QDir::fromNativeSeparators(pattern))) return true;
    }
    return false;
}

bool looksSensitivePath(const QString& path) {
    const QString lower = path.toCaseFolded();
    static const QStringList markers = {
        QStringLiteral("token"), QStringLiteral("credential"), QStringLiteral("cookie"),
        QStringLiteral("login data"), QStringLiteral("web data"), QStringLiteral("password"),
        QStringLiteral("secret"), QStringLiteral("sessionstore"), QStringLiteral("wallet")
    };
    for (const QString& marker : markers) {
        if (lower.contains(marker)) return true;
    }
    return false;
}

bool looksSensitiveText(const QString& path, const QByteArray& data) {
    if (data.size() > 2 * 1024 * 1024) return false;
    const QString suffix = QFileInfo(path).suffix().toCaseFolded();
    static const QSet<QString> textTypes = {
        QStringLiteral("ini"), QStringLiteral("json"), QStringLiteral("yaml"),
        QStringLiteral("yml"), QStringLiteral("xml"), QStringLiteral("conf"),
        QStringLiteral("cfg"), QStringLiteral("toml"), QStringLiteral("txt")
    };
    if (!textTypes.contains(suffix)) return false;
    const QString text = QString::fromUtf8(data.left(2 * 1024 * 1024));
    static const QRegularExpression secretAssignment(
        QStringLiteral(R"((?:password|passwd|token|secret|api[_-]?key|credential)\s*["']?\s*[:=]\s*["']?\s*[^\s"',}]{4,})"),
        QRegularExpression::CaseInsensitiveOption);
    return secretAssignment.match(text).hasMatch();
}

bool hasDangerousExtension(const QString& path) {
    static const QSet<QString> blocked = {
        QStringLiteral("exe"), QStringLiteral("dll"), QStringLiteral("sys"), QStringLiteral("msi"),
        QStringLiteral("com"), QStringLiteral("scr"), QStringLiteral("bat"), QStringLiteral("cmd"),
        QStringLiteral("ps1"), QStringLiteral("vbs"), QStringLiteral("js"), QStringLiteral("jse"),
        QStringLiteral("wsf"), QStringLiteral("lnk"), QStringLiteral("url"), QStringLiteral("reg")
    };
    return blocked.contains(QFileInfo(path).suffix().toCaseFolded());
}

bool writeJsonAtomic(const QString& path, const QJsonObject& object, QString* error) {
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly)) {
        if (error) *error = file.errorString();
        return false;
    }
    const QByteArray bytes = QJsonDocument(object).toJson(QJsonDocument::Indented);
    if (file.write(bytes) != bytes.size() || !file.commit()) {
        if (error) *error = file.errorString();
        return false;
    }
    return true;
}

bool readJsonObject(const QByteArray& bytes, QJsonObject* result, QString* error) {
    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(bytes, &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
        if (error) *error = QStringLiteral("Invalid JSON: %1").arg(parseError.errorString());
        return false;
    }
    *result = document.object();
    return true;
}

bool readJsonFile(const QString& path, QJsonObject* result, QString* error) {
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        if (error) *error = file.errorString();
        return false;
    }
    return readJsonObject(file.readAll(), result, error);
}

QString makeSessionId() {
    return QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd-HHmmss")) +
           QLatin1Char('-') + QUuid::createUuid().toString(QUuid::Id128).left(8);
}

bool validSessionId(const QString& value) {
    static const QRegularExpression allowed(QStringLiteral("^[A-Za-z0-9_-]{1,80}$"));
    return allowed.match(value).hasMatch();
}

QByteArray fileHash(const QString& path) {
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) return {};
    QCryptographicHash hash(QCryptographicHash::Sha256);
    if (!hash.addData(&file)) return {};
    return hash.result();
}

bool isRecipePresent(const Recipe& recipe, const PathContext& context,
                     const QList<InstalledApp>& installed, int* fileRules, int* registryRules) {
    bool matchedInstall = false;
    for (const InstalledApp& app : installed) {
        for (const QString& pattern : recipe.displayNamePatterns) {
            if (wildcardMatch(app.displayName, pattern)) {
                matchedInstall = true;
                break;
            }
        }
        if (matchedInstall) break;
    }
    int files = 0;
    for (const FileRule& rule : recipe.files) {
        QString expansionError;
        const QString expanded = context.expand(rule.path, &expansionError);
        if (!expanded.isEmpty() && QFileInfo::exists(expanded)) ++files;
    }
    int registry = 0;
    for (const QString& key : recipe.registry) {
        if (Registry::exists(key)) ++registry;
    }
    if (fileRules) *fileRules = files;
    if (registryRules) *registryRules = registry;
    return matchedInstall || files > 0 || registry > 0;
}

struct CollectedFile {
    QString logicalPath;
    QString sourcePath;
    QByteArray data;
    QDateTime modifiedUtc;
};

void collectRule(const FileRule& rule, const PathContext& context,
                 QList<CollectedFile>* output, QJsonArray* excluded) {
    QString expansionError;
    const QString expanded = context.expand(rule.path, &expansionError);
    if (expanded.isEmpty()) return;
    const QFileInfo rootInfo(expanded);
    if (!rootInfo.exists()) return;

    auto consider = [&](const QFileInfo& info, const QString& relative, const QString& logical) {
        const QString portableRelative = QDir::fromNativeSeparators(relative);
        QString reason;
        if (info.isSymLink()) reason = QStringLiteral("symbolic-link");
        else if (!info.isFile()) reason = QStringLiteral("not-a-file");
        else if (matchesAny(portableRelative, rule.exclude)) reason = QStringLiteral("recipe-exclusion");
        else if (looksSensitivePath(portableRelative)) reason = QStringLiteral("sensitive-name");
        else if (hasDangerousExtension(info.filePath())) reason = QStringLiteral("executable-content");
        else if (info.size() > MaxSettingsFileBytes) reason = QStringLiteral("larger-than-64-MiB");
        if (!reason.isEmpty()) {
            excluded->append(QJsonObject{{QStringLiteral("path"), logical}, {QStringLiteral("reason"), reason}});
            return;
        }
        QFile file(info.filePath());
        if (!file.open(QIODevice::ReadOnly)) {
            excluded->append(QJsonObject{{QStringLiteral("path"), logical}, {QStringLiteral("reason"), QStringLiteral("unreadable")}});
            return;
        }
        QByteArray data = file.readAll();
        if (looksSensitiveText(info.filePath(), data)) {
            excluded->append(QJsonObject{{QStringLiteral("path"), logical}, {QStringLiteral("reason"), QStringLiteral("possible-secret")}});
            return;
        }
        output->append(CollectedFile{logical, info.absoluteFilePath(), data, info.lastModified().toUTC()});
    };

    if (rootInfo.isFile() || rootInfo.isSymLink()) {
        consider(rootInfo, rootInfo.fileName(), QDir::fromNativeSeparators(rule.path));
        return;
    }
    const QDir root(rootInfo.absoluteFilePath());
    const QDirIterator::IteratorFlags flags = rule.recursive ? QDirIterator::Subdirectories : QDirIterator::NoIteratorFlags;
    QDirIterator iterator(root.absolutePath(), QDir::Files | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System,
                          flags);
    while (iterator.hasNext()) {
        iterator.next();
        const QFileInfo info = iterator.fileInfo();
        const QString relative = QDir::fromNativeSeparators(root.relativeFilePath(info.absoluteFilePath()));
        const QString logical = QDir::fromNativeSeparators(rule.path) + QLatin1Char('/') + relative;
        consider(info, relative, logical);
    }
}

bool loadPackManifest(const QString& path, const QByteArray& password, PackContents* pack,
                      QJsonObject* manifest, QString* error) {
    if (!StatePack::read(path, password, pack, error)) return false;
    const auto it = pack->entries.constFind(QStringLiteral("_manifest.json"));
    if (it == pack->entries.cend() || !readJsonObject(it.value(), manifest, error)) {
        if (error && error->isEmpty()) *error = QStringLiteral("StatePack manifest is missing.");
        return false;
    }
    if (manifest->value(QStringLiteral("schemaVersion")).toInt() != 1) {
        if (error) *error = QStringLiteral("Unsupported manifest schema.");
        return false;
    }
    return true;
}

} // namespace

PathContext PathContext::system() {
    const QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
    PathContext result;
    result.userProfile = environment.value(QStringLiteral("USERPROFILE"), QDir::homePath());
    result.appData = environment.value(QStringLiteral("APPDATA"), result.userProfile + QStringLiteral("/AppData/Roaming"));
    result.localAppData = environment.value(QStringLiteral("LOCALAPPDATA"), result.userProfile + QStringLiteral("/AppData/Local"));
    result.programData = environment.value(QStringLiteral("PROGRAMDATA"), QStringLiteral("C:/ProgramData"));
    result.documents = QDir(result.userProfile).filePath(QStringLiteral("Documents"));
    result.stateHome = QDir(result.localAppData).filePath(QStringLiteral("StateLift"));
    return result;
}

PathContext PathContext::fixture(const QString& profileRoot, const QString& customStateHome) {
    const QString root = QFileInfo(profileRoot).absoluteFilePath();
    PathContext result;
    result.userProfile = root;
    result.appData = QDir(root).filePath(QStringLiteral("AppData/Roaming"));
    result.localAppData = QDir(root).filePath(QStringLiteral("AppData/Local"));
    result.programData = QDir(root).filePath(QStringLiteral("ProgramData"));
    result.documents = QDir(root).filePath(QStringLiteral("Documents"));
    result.stateHome = customStateHome.isEmpty() ? QDir(root).filePath(QStringLiteral("StateLiftData"))
                                                  : QFileInfo(customStateHome).absoluteFilePath();
    return result;
}

QString PathContext::expand(const QString& logicalPath, QString* error) const {
    QString logical = QDir::fromNativeSeparators(logicalPath);
    if (logical.contains(QStringLiteral("../")) || logical.endsWith(QStringLiteral("/..")) ||
        logical == QStringLiteral("..") || logical.contains(QLatin1Char(':')) ||
        logical.contains(QRegularExpression(QStringLiteral("[\\x00-\\x1f]")))) {
        if (error) *error = QStringLiteral("Path traversal is not allowed: %1").arg(logicalPath);
        return {};
    }
    static const QRegularExpression reserved(
        QStringLiteral(R"(^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$)"),
        QRegularExpression::CaseInsensitiveOption);
    const QStringList segments = logical.split(QLatin1Char('/'), Qt::SkipEmptyParts);
    for (const QString& segment : segments) {
        if (segment.endsWith(QLatin1Char('.')) || segment.endsWith(QLatin1Char(' ')) ||
            reserved.match(segment).hasMatch()) {
            if (error) *error = QStringLiteral("Unsafe Windows path segment: %1").arg(segment);
            return {};
        }
    }
    struct Mapping { const char* token; const QString* root; };
    const Mapping mappings[] = {
        {"%LOCALAPPDATA%", &localAppData}, {"%APPDATA%", &appData},
        {"%USERPROFILE%", &userProfile}, {"%PROGRAMDATA%", &programData},
        {"%DOCUMENTS%", &documents}
    };
    for (const Mapping& mapping : mappings) {
        const QString token = QString::fromLatin1(mapping.token);
        if (logical.compare(token, Qt::CaseInsensitive) == 0) return normalizedPath(*mapping.root);
        if (logical.startsWith(token + QLatin1Char('/'), Qt::CaseInsensitive)) {
            const QString result = normalizedPath(QDir(*mapping.root).filePath(logical.mid(token.size() + 1)));
            if (!isWithin(result, *mapping.root)) {
                if (error) *error = QStringLiteral("Expanded path escaped its root.");
                return {};
            }
            return result;
        }
    }
    if (error) *error = QStringLiteral("Path must start with a supported placeholder: %1").arg(logicalPath);
    return {};
}

bool PathContext::isAllowedTarget(const QString& absolutePath) const {
    if (hasDangerousExtension(absolutePath)) return false;
    const QString portable = QDir::fromNativeSeparators(absolutePath).toCaseFolded();
    if (portable.contains(QStringLiteral("/startup/")) || portable.endsWith(QStringLiteral("/startup"))) return false;
    if (QFileInfo(absolutePath).isSymLink()) return false;
    const QStringList roots = {appData, localAppData, documents, programData};
    for (const QString& root : roots) {
        if (!isWithin(absolutePath, root)) continue;
        QString existingParent = QFileInfo(absolutePath).absolutePath();
        while (!QFileInfo::exists(existingParent)) {
            const QString next = QFileInfo(existingParent).absolutePath();
            if (next == existingParent) return false;
            existingParent = next;
        }
        const QString physicalParent = QFileInfo(existingParent).canonicalFilePath();
        QString physicalRoot = QFileInfo(root).canonicalFilePath();
        if (physicalRoot.isEmpty()) physicalRoot = QFileInfo(root).absoluteFilePath();
        return !physicalParent.isEmpty() && isWithin(physicalParent, physicalRoot);
    }
    return false;
}

QList<Recipe> RecipeStore::loadBuiltIn(QStringList* errors) {
    QList<Recipe> result;
    const QDir directory(QStringLiteral(":/recipes"));
    for (const QString& name : directory.entryList({QStringLiteral("*.json")}, QDir::Files, QDir::Name)) {
        QFile file(directory.filePath(name));
        if (!file.open(QIODevice::ReadOnly)) {
            if (errors) errors->append(name + QStringLiteral(": ") + file.errorString());
            continue;
        }
        Recipe recipe;
        QString error;
        if (parse(file.readAll(), &recipe, &error)) result.append(recipe);
        else if (errors) errors->append(name + QStringLiteral(": ") + error);
    }
    return result;
}

QList<Recipe> RecipeStore::loadDirectory(const QString& path, QStringList* errors) {
    QList<Recipe> result;
    const QDir directory(path);
    for (const QString& name : directory.entryList({QStringLiteral("*.json")}, QDir::Files, QDir::Name)) {
        QFile file(directory.filePath(name));
        if (!file.open(QIODevice::ReadOnly)) {
            if (errors) errors->append(name + QStringLiteral(": ") + file.errorString());
            continue;
        }
        Recipe recipe;
        QString error;
        if (parse(file.readAll(), &recipe, &error)) result.append(recipe);
        else if (errors) errors->append(name + QStringLiteral(": ") + error);
    }
    return result;
}

bool RecipeStore::parse(const QByteArray& json, Recipe* recipe, QString* error) {
    if (!recipe) return false;
    QJsonObject root;
    if (!readJsonObject(json, &root, error)) return false;
    Recipe parsed;
    parsed.schemaVersion = root.value(QStringLiteral("schemaVersion")).toInt();
    parsed.id = root.value(QStringLiteral("id")).toString().trimmed();
    parsed.displayName = root.value(QStringLiteral("displayName")).toString().trimmed();
    parsed.version = root.value(QStringLiteral("version")).toString().trimmed();
    parsed.wingetId = root.value(QStringLiteral("install")).toObject().value(QStringLiteral("winget")).toString().trimmed();
    const QJsonArray patterns = root.value(QStringLiteral("detect")).toObject().value(QStringLiteral("displayName")).toArray();
    for (const QJsonValue& value : patterns) if (value.isString()) parsed.displayNamePatterns.append(value.toString());
    const QJsonArray files = root.value(QStringLiteral("files")).toArray();
    for (const QJsonValue& value : files) {
        const QJsonObject file = value.toObject();
        FileRule rule;
        rule.path = QDir::fromNativeSeparators(file.value(QStringLiteral("path")).toString());
        rule.recursive = file.value(QStringLiteral("recursive")).toBool(true);
        for (const QJsonValue& exclusion : file.value(QStringLiteral("exclude")).toArray()) {
            if (exclusion.isString()) rule.exclude.append(QDir::fromNativeSeparators(exclusion.toString()));
        }
        parsed.files.append(rule);
    }
    for (const QJsonValue& value : root.value(QStringLiteral("registry")).toArray()) {
        if (value.isString()) parsed.registry.append(value.toString());
    }

    static const QRegularExpression idPattern(QStringLiteral("^[A-Za-z0-9][A-Za-z0-9._+-]{1,127}$"));
    if (parsed.schemaVersion != 1 || !idPattern.match(parsed.id).hasMatch() || parsed.displayName.isEmpty() ||
        parsed.version.isEmpty() || parsed.wingetId.isEmpty() || parsed.displayNamePatterns.isEmpty() ||
        (parsed.files.isEmpty() && parsed.registry.isEmpty())) {
        if (error) *error = QStringLiteral("Recipe is missing required or valid fields.");
        return false;
    }
    for (const FileRule& rule : parsed.files) {
        PathContext dummy = PathContext::fixture(QStringLiteral("C:/StateLiftRecipeValidation"));
        QString pathError;
        if (rule.path.isEmpty() || dummy.expand(rule.path, &pathError).isEmpty()) {
            if (error) *error = QStringLiteral("Invalid file rule '%1': %2").arg(rule.path, pathError);
            return false;
        }
    }
    for (const QString& key : parsed.registry) {
        if (!key.startsWith(QStringLiteral("HKCU\\Software\\"), Qt::CaseInsensitive) ||
            key.count(QLatin1Char('\\')) < 2) {
            if (error) *error = QStringLiteral("Registry recipes are restricted to application keys below HKCU\\Software.");
            return false;
        }
    }
    *recipe = parsed;
    return true;
}

StateLiftEngine::StateLiftEngine(PathContext context) : context_(std::move(context)) {}

QList<ScanResult> StateLiftEngine::scan(const QList<Recipe>& recipes, QString* error) const {
    const QList<InstalledApp> installed = Registry::installedApps(error);
    QList<ScanResult> result;
    for (const Recipe& recipe : recipes) {
        ScanResult scan;
        scan.recipe = recipe;
        scan.installed = isRecipePresent(recipe, context_, installed,
                                         &scan.existingFileRules, &scan.existingRegistryRules);
        result.append(scan);
    }
    return result;
}

bool StateLiftEngine::pack(const QString& outputPath, const QList<Recipe>& recipes,
                           const QStringList& selectedIds, const QByteArray& password,
                           QJsonObject* summary, QString* error) const {
    const QList<InstalledApp> installed = Registry::installedApps();
    const QSet<QString> selection(selectedIds.cbegin(), selectedIds.cend());
    QSet<QString> foundSelection;
    QList<PackEntry> entries;
    QJsonArray apps;
    QJsonArray files;
    QJsonArray registryEntries;
    QJsonArray exclusions;
    qint64 totalBytes = 0;
    int fileIndex = 0;
    int registryIndex = 0;

    for (const Recipe& recipe : recipes) {
        if (!selection.isEmpty() && !selection.contains(recipe.id)) continue;
        if (selection.contains(recipe.id)) foundSelection.insert(recipe.id);
        int existingFiles = 0, existingRegistry = 0;
        const bool present = isRecipePresent(recipe, context_, installed, &existingFiles, &existingRegistry);
        if (!present && selection.isEmpty()) continue;

        QList<CollectedFile> collected;
        QJsonArray recipeExclusions;
        for (const FileRule& rule : recipe.files) collectRule(rule, context_, &collected, &recipeExclusions);
        for (const QJsonValue& value : recipeExclusions) {
            QJsonObject object = value.toObject();
            object.insert(QStringLiteral("appId"), recipe.id);
            exclusions.append(object);
        }

        int appFileCount = 0;
        int appRegistryCount = 0;
        for (const CollectedFile& file : collected) {
            const QString entryName = QStringLiteral("files/%1/%2").arg(recipe.id).arg(fileIndex++);
            const QByteArray hash = QCryptographicHash::hash(file.data, QCryptographicHash::Sha256);
            entries.append(PackEntry{entryName, file.data});
            files.append(QJsonObject{
                {QStringLiteral("appId"), recipe.id}, {QStringLiteral("logicalPath"), file.logicalPath},
                {QStringLiteral("entry"), entryName}, {QStringLiteral("size"), file.data.size()},
                {QStringLiteral("sha256"), QString::fromLatin1(hash.toHex())},
                {QStringLiteral("modifiedUtc"), file.modifiedUtc.toString(Qt::ISODateWithMs)}
            });
            totalBytes += file.data.size();
            ++appFileCount;
        }
        for (const QString& key : recipe.registry) {
            if (!Registry::exists(key)) continue;
            QString registryError;
            const QJsonObject snapshot = Registry::snapshot(key, &registryError);
            if (snapshot.isEmpty()) {
                if (error) *error = QStringLiteral("Could not snapshot %1: %2").arg(key, registryError);
                return false;
            }
            const QString entryName = QStringLiteral("registry/%1/%2.json").arg(recipe.id).arg(registryIndex++);
            const QByteArray data = QJsonDocument(snapshot).toJson(QJsonDocument::Compact);
            entries.append(PackEntry{entryName, data});
            registryEntries.append(QJsonObject{{QStringLiteral("appId"), recipe.id},
                                               {QStringLiteral("key"), key},
                                               {QStringLiteral("entry"), entryName}});
            totalBytes += data.size();
            ++appRegistryCount;
        }
        if (appFileCount > 0 || appRegistryCount > 0) {
            apps.append(QJsonObject{{QStringLiteral("id"), recipe.id},
                                    {QStringLiteral("displayName"), recipe.displayName},
                                    {QStringLiteral("wingetId"), recipe.wingetId},
                                    {QStringLiteral("recipeVersion"), recipe.version},
                                    {QStringLiteral("files"), appFileCount},
                                    {QStringLiteral("registry"), appRegistryCount}});
        }
    }
    if (!selection.isEmpty() && foundSelection != selection) {
        QSet<QString> missing = selection;
        missing.subtract(foundSelection);
        if (error) *error = QStringLiteral("Unknown recipe id(s): %1").arg(QStringList(missing.cbegin(), missing.cend()).join(QStringLiteral(", ")));
        return false;
    }
    if (apps.isEmpty()) {
        if (error) *error = QStringLiteral("No supported settings were found. Run 'statelift scan' first.");
        return false;
    }

    QJsonObject manifest{
        {QStringLiteral("schemaVersion"), 1},
        {QStringLiteral("engineVersion"), QString::fromLatin1(STATELIFT_VERSION)},
        {QStringLiteral("createdUtc"), QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)},
        {QStringLiteral("source"), QJsonObject{{QStringLiteral("os"), QSysInfo::prettyProductName()},
                                               {QStringLiteral("architecture"), QSysInfo::currentCpuArchitecture()}}},
        {QStringLiteral("apps"), apps}, {QStringLiteral("files"), files},
        {QStringLiteral("registry"), registryEntries}, {QStringLiteral("excluded"), exclusions},
        {QStringLiteral("payloadBytes"), totalBytes}
    };
    entries.prepend(PackEntry{QStringLiteral("_manifest.json"), QJsonDocument(manifest).toJson(QJsonDocument::Compact)});
    if (!StatePack::write(outputPath, entries, password, error)) return false;
    if (summary) *summary = manifest;
    return true;
}

bool StateLiftEngine::inspect(const QString& packPath, const QByteArray& password,
                              QJsonObject* manifest, QString* error) const {
    PackContents pack;
    return loadPackManifest(packPath, password, &pack, manifest, error);
}

bool StateLiftEngine::previewRestore(const QString& packPath, const QByteArray& password,
                                     QJsonArray* changes, QString* error) const {
    if (!changes) return false;
    PackContents pack;
    QJsonObject manifest;
    if (!loadPackManifest(packPath, password, &pack, &manifest, error)) return false;
    QJsonArray result;
    for (const QJsonValue& value : manifest.value(QStringLiteral("files")).toArray()) {
        const QJsonObject file = value.toObject();
        QString pathError;
        const QString target = context_.expand(file.value(QStringLiteral("logicalPath")).toString(), &pathError);
        if (target.isEmpty() || !context_.isAllowedTarget(target)) {
            if (error) *error = pathError.isEmpty() ? QStringLiteral("Unsafe restore target: %1").arg(target) : pathError;
            return false;
        }
        const QString entry = file.value(QStringLiteral("entry")).toString();
        if (!pack.entries.contains(entry)) {
            if (error) *error = QStringLiteral("Missing payload entry: %1").arg(entry);
            return false;
        }
        QString action = QStringLiteral("create");
        if (QFileInfo::exists(target)) {
            action = fileHash(target) == QCryptographicHash::hash(pack.entries.value(entry), QCryptographicHash::Sha256)
                         ? QStringLiteral("unchanged") : QStringLiteral("replace");
        }
        result.append(QJsonObject{{QStringLiteral("type"), QStringLiteral("file")},
                                  {QStringLiteral("action"), action},
                                  {QStringLiteral("target"), QDir::toNativeSeparators(target)},
                                  {QStringLiteral("appId"), file.value(QStringLiteral("appId"))}});
    }
    for (const QJsonValue& value : manifest.value(QStringLiteral("registry")).toArray()) {
        const QJsonObject item = value.toObject();
        const QString key = item.value(QStringLiteral("key")).toString();
        if (!pack.entries.contains(item.value(QStringLiteral("entry")).toString())) {
            if (error) *error = QStringLiteral("Missing registry payload for %1.").arg(key);
            return false;
        }
        result.append(QJsonObject{{QStringLiteral("type"), QStringLiteral("registry")},
                                  {QStringLiteral("action"), Registry::exists(key) ? QStringLiteral("merge") : QStringLiteral("create")},
                                  {QStringLiteral("target"), key},
                                  {QStringLiteral("appId"), item.value(QStringLiteral("appId"))}});
    }
    *changes = result;
    return true;
}

bool StateLiftEngine::restore(const QString& packPath, const QByteArray& password,
                              bool installApps, QString* sessionId, QString* error) const {
    PackContents pack;
    QJsonObject manifest;
    if (!loadPackManifest(packPath, password, &pack, &manifest, error)) return false;

    if (installApps) {
        for (const QJsonValue& value : manifest.value(QStringLiteral("apps")).toArray()) {
            const QString id = value.toObject().value(QStringLiteral("wingetId")).toString();
            if (id.isEmpty()) continue;
            QProcess process;
            process.setProgram(QStringLiteral("winget.exe"));
            process.setArguments({QStringLiteral("install"), QStringLiteral("--id"), id,
                                  QStringLiteral("--exact"), QStringLiteral("--silent"),
                                  QStringLiteral("--no-upgrade"),
                                  QStringLiteral("--accept-package-agreements"),
                                  QStringLiteral("--accept-source-agreements")});
            process.setProcessChannelMode(QProcess::ForwardedChannels);
            process.start();
            const bool started = process.waitForStarted(10000);
            const bool finished = started && process.waitForFinished(30 * 60 * 1000);
            if (started && !finished) {
                process.terminate();
                if (!process.waitForFinished(5000)) process.kill();
            }
            if (!started || !finished || process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0) {
                if (error) *error = QStringLiteral("WinGet could not install %1. No settings were changed.").arg(id);
                return false;
            }
        }
    }

    const QString id = makeSessionId();
    const QString rollbackRoot = QDir(context_.stateHome).filePath(QStringLiteral("rollbacks"));
    const QString sessionRoot = QDir(rollbackRoot).filePath(id);
    if (!QDir().mkpath(QDir(sessionRoot).filePath(QStringLiteral("files"))) ||
        !QDir().mkpath(QDir(sessionRoot).filePath(QStringLiteral("registry")))) {
        if (error) *error = QStringLiteral("Could not create rollback session.");
        return false;
    }
    QJsonObject journal{{QStringLiteral("schemaVersion"), 1}, {QStringLiteral("sessionId"), id},
                        {QStringLiteral("createdUtc"), QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)},
                        {QStringLiteral("state"), QStringLiteral("in-progress")},
                        {QStringLiteral("files"), QJsonArray{}}, {QStringLiteral("registry"), QJsonArray{}}};
    const QString journalPath = QDir(sessionRoot).filePath(QStringLiteral("rollback.json"));
    if (!writeJsonAtomic(journalPath, journal, error)) return false;

    auto failAndRollback = [&](const QString& reason) {
        QString rollbackError;
        rollback(id, &rollbackError);
        if (error) {
            *error = reason;
            if (!rollbackError.isEmpty()) *error += QStringLiteral(" Automatic rollback also failed: ") + rollbackError;
        }
        return false;
    };

    int fileIndex = 0;
    for (const QJsonValue& value : manifest.value(QStringLiteral("files")).toArray()) {
        const QJsonObject item = value.toObject();
        const QString entry = item.value(QStringLiteral("entry")).toString();
        if (!pack.entries.contains(entry)) return failAndRollback(QStringLiteral("Missing payload entry %1.").arg(entry));
        QString pathError;
        const QString target = context_.expand(item.value(QStringLiteral("logicalPath")).toString(), &pathError);
        if (target.isEmpty() || !context_.isAllowedTarget(target)) {
            return failAndRollback(pathError.isEmpty() ? QStringLiteral("Unsafe restore target.") : pathError);
        }
        const bool existed = QFileInfo::exists(target);
        const QString backupName = QStringLiteral("files/%1.bin").arg(fileIndex++);
        const QString backupPath = QDir(sessionRoot).filePath(backupName);
        if (existed && !QFile::copy(target, backupPath)) {
            return failAndRollback(QStringLiteral("Could not back up %1.").arg(target));
        }
        QJsonArray fileJournal = journal.value(QStringLiteral("files")).toArray();
        fileJournal.append(QJsonObject{{QStringLiteral("target"), target}, {QStringLiteral("existed"), existed},
                                       {QStringLiteral("backup"), existed ? backupName : QString()}});
        journal.insert(QStringLiteral("files"), fileJournal);
        QString journalError;
        if (!writeJsonAtomic(journalPath, journal, &journalError)) return failAndRollback(journalError);
        if (!QDir().mkpath(QFileInfo(target).absolutePath())) return failAndRollback(QStringLiteral("Could not create target directory."));
        QSaveFile destination(target);
        if (!destination.open(QIODevice::WriteOnly) || destination.write(pack.entries.value(entry)) != pack.entries.value(entry).size() ||
            !destination.commit()) {
            return failAndRollback(QStringLiteral("Could not restore %1: %2").arg(target, destination.errorString()));
        }
        const QDateTime modified = QDateTime::fromString(item.value(QStringLiteral("modifiedUtc")).toString(), Qt::ISODateWithMs);
        if (modified.isValid()) {
            QFile restored(target);
            if (restored.open(QIODevice::ReadOnly)) {
                restored.setFileTime(modified, QFileDevice::FileModificationTime);
            }
        }
    }

    int registryIndex = 0;
    for (const QJsonValue& value : manifest.value(QStringLiteral("registry")).toArray()) {
        const QJsonObject item = value.toObject();
        const QString key = item.value(QStringLiteral("key")).toString();
        const QString entry = item.value(QStringLiteral("entry")).toString();
        if (!pack.entries.contains(entry)) return failAndRollback(QStringLiteral("Missing registry payload for %1.").arg(key));
        QString registryError;
        const QJsonObject current = Registry::snapshot(key, &registryError);
        if (current.isEmpty()) return failAndRollback(QStringLiteral("Could not back up %1: %2").arg(key, registryError));
        const QString backupName = QStringLiteral("registry/%1.json").arg(registryIndex++);
        if (!writeJsonAtomic(QDir(sessionRoot).filePath(backupName), current, &registryError)) {
            return failAndRollback(QStringLiteral("Could not store registry rollback: %1").arg(registryError));
        }
        QJsonArray registryJournal = journal.value(QStringLiteral("registry")).toArray();
        registryJournal.append(QJsonObject{{QStringLiteral("key"), key}, {QStringLiteral("backup"), backupName}});
        journal.insert(QStringLiteral("registry"), registryJournal);
        if (!writeJsonAtomic(journalPath, journal, &registryError)) return failAndRollback(registryError);
        QJsonObject desired;
        if (!readJsonObject(pack.entries.value(entry), &desired, &registryError) ||
            !desired.value(QStringLiteral("exists")).toBool() ||
            !Registry::apply(key, desired, &registryError)) {
            return failAndRollback(QStringLiteral("Could not restore %1: %2").arg(key, registryError));
        }
    }

    journal.insert(QStringLiteral("state"), QStringLiteral("completed"));
    journal.insert(QStringLiteral("completedUtc"), QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs));
    QString finalJournalError;
    if (!writeJsonAtomic(journalPath, journal, &finalJournalError)) return failAndRollback(finalJournalError);
    if (sessionId) *sessionId = id;
    return true;
}

bool StateLiftEngine::rollback(const QString& sessionId, QString* error) const {
    if (!validSessionId(sessionId)) {
        if (error) *error = QStringLiteral("Invalid rollback session id.");
        return false;
    }
    const QString rollbackRoot = QDir(context_.stateHome).filePath(QStringLiteral("rollbacks"));
    const QString sessionRoot = QDir(rollbackRoot).filePath(sessionId);
    if (!isWithin(sessionRoot, rollbackRoot)) {
        if (error) *error = QStringLiteral("Unsafe rollback path.");
        return false;
    }
    const QString journalPath = QDir(sessionRoot).filePath(QStringLiteral("rollback.json"));
    QJsonObject journal;
    if (!readJsonFile(journalPath, &journal, error)) return false;

    QJsonArray registryActions = journal.value(QStringLiteral("registry")).toArray();
    for (qsizetype i = registryActions.size(); i-- > 0;) {
        const QJsonObject action = registryActions.at(i).toObject();
        const QString key = action.value(QStringLiteral("key")).toString();
        const QString backupPath = QDir(sessionRoot).filePath(action.value(QStringLiteral("backup")).toString());
        if (!isWithin(backupPath, sessionRoot)) {
            if (error) *error = QStringLiteral("Unsafe registry rollback entry.");
            return false;
        }
        QJsonObject snapshot;
        if (!readJsonFile(backupPath, &snapshot, error)) return false;
        QString registryError;
        if (!Registry::removeTree(key, &registryError) ||
            (snapshot.value(QStringLiteral("exists")).toBool() && !Registry::apply(key, snapshot, &registryError))) {
            if (error) *error = QStringLiteral("Could not roll back %1: %2").arg(key, registryError);
            return false;
        }
    }

    QJsonArray fileActions = journal.value(QStringLiteral("files")).toArray();
    for (qsizetype i = fileActions.size(); i-- > 0;) {
        const QJsonObject action = fileActions.at(i).toObject();
        const QString target = action.value(QStringLiteral("target")).toString();
        if (!context_.isAllowedTarget(target)) {
            if (error) *error = QStringLiteral("Unsafe file rollback target: %1").arg(target);
            return false;
        }
        if (!action.value(QStringLiteral("existed")).toBool()) {
            if (QFileInfo::exists(target) && !QFile::remove(target)) {
                if (error) *error = QStringLiteral("Could not remove newly restored file %1.").arg(target);
                return false;
            }
            continue;
        }
        const QString backupPath = QDir(sessionRoot).filePath(action.value(QStringLiteral("backup")).toString());
        if (!isWithin(backupPath, sessionRoot)) {
            if (error) *error = QStringLiteral("Unsafe file rollback entry.");
            return false;
        }
        QFile source(backupPath);
        if (!source.open(QIODevice::ReadOnly)) {
            if (error) *error = source.errorString();
            return false;
        }
        QSaveFile destination(target);
        const QByteArray data = source.readAll();
        if (!destination.open(QIODevice::WriteOnly) || destination.write(data) != data.size() || !destination.commit()) {
            if (error) *error = QStringLiteral("Could not restore backup for %1.").arg(target);
            return false;
        }
    }
    journal.insert(QStringLiteral("state"), QStringLiteral("rolled-back"));
    journal.insert(QStringLiteral("rolledBackUtc"), QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs));
    return writeJsonAtomic(journalPath, journal, error);
}

QStringList StateLiftEngine::rollbackSessions() const {
    const QDir directory(QDir(context_.stateHome).filePath(QStringLiteral("rollbacks")));
    return directory.entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Time);
}

QString humanBytes(qint64 bytes) {
    static const QStringList units = {QStringLiteral("B"), QStringLiteral("KiB"),
                                      QStringLiteral("MiB"), QStringLiteral("GiB")};
    double value = static_cast<double>(bytes);
    int unit = 0;
    while (value >= 1024.0 && unit < units.size() - 1) {
        value /= 1024.0;
        ++unit;
    }
    return unit == 0 ? QStringLiteral("%1 %2").arg(bytes).arg(units.at(unit))
                     : QStringLiteral("%1 %2").arg(value, 0, 'f', 1).arg(units.at(unit));
}

} // namespace statelift
