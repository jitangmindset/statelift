#include "Crypto.h"
#include "StateLift.h"
#include "StatePack.h"

#include <windows.h>

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QProcessEnvironment>
#include <QSet>
#include <QTextStream>

using namespace statelift;

namespace {

QTextStream qout(stdout);
QTextStream qerr(stderr);

void usage() {
    qout << "StateLift " STATELIFT_VERSION " - move Windows application settings safely\n\n"
            "Usage:\n"
            "  statelift scan [--json] [--recipes DIR]\n"
            "  statelift pack OUTPUT.state [--apps ID,ID] [--encrypt] [--force]\n"
            "  statelift inspect ARCHIVE.state [--json]\n"
            "  statelift restore ARCHIVE.state --preview [--install]\n"
            "  statelift restore ARCHIVE.state [--install] [--yes]\n"
            "  statelift rollback list\n"
            "  statelift rollback SESSION [--yes]\n"
            "  statelift recipes list|validate [--recipes DIR]\n\n"
            "Global test options: --profile-root DIR --state-home DIR\n"
            "Passwords are read from a hidden prompt, never from command-line arguments.\n";
}

bool takeFlag(QStringList* args, const QString& name) {
    const int index = args->indexOf(name);
    if (index < 0) return false;
    args->removeAt(index);
    return true;
}

QString takeValue(QStringList* args, const QString& name, QString* error) {
    const int index = args->indexOf(name);
    if (index < 0) return {};
    if (index + 1 >= args->size() || args->at(index + 1).startsWith(QStringLiteral("--"))) {
        if (error) *error = QStringLiteral("%1 requires a value.").arg(name);
        return {};
    }
    const QString value = args->at(index + 1);
    args->removeAt(index + 1);
    args->removeAt(index);
    return value;
}

QByteArray readPassword(const QString& prompt, bool confirm, QString* error) {
    const QByteArray environmentPassword = qgetenv("STATELIFT_PASSWORD");
    if (!environmentPassword.isEmpty()) return environmentPassword;

    const HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD oldMode = 0;
    if (input == INVALID_HANDLE_VALUE || !GetConsoleMode(input, &oldMode)) {
        if (error) *error = QStringLiteral("No interactive console. Set STATELIFT_PASSWORD for automation.");
        return {};
    }
    auto once = [&](const QString& label) -> QByteArray {
        qerr << label;
        qerr.flush();
        SetConsoleMode(input, oldMode & ~ENABLE_ECHO_INPUT);
        wchar_t buffer[1024]{};
        DWORD read = 0;
        const BOOL ok = ReadConsoleW(input, buffer, 1023, &read, nullptr);
        SetConsoleMode(input, oldMode);
        qerr << '\n';
        if (!ok) return {};
        while (read > 0 && (buffer[read - 1] == L'\r' || buffer[read - 1] == L'\n')) --read;
        const QString value = QString::fromWCharArray(buffer, static_cast<int>(read));
        SecureZeroMemory(buffer, sizeof(buffer));
        return value.toUtf8();
    };
    QByteArray first = once(prompt);
    if (first.size() < 8) {
        if (error) *error = QStringLiteral("Password must contain at least 8 characters.");
        Crypto::wipe(first);
        return {};
    }
    if (confirm) {
        QByteArray second = once(QStringLiteral("Confirm password: "));
        const bool same = first == second;
        Crypto::wipe(second);
        if (!same) {
            if (error) *error = QStringLiteral("Passwords do not match.");
            Crypto::wipe(first);
            return {};
        }
    }
    return first;
}

bool confirm(const QString& prompt) {
    qout << prompt << " [y/N] ";
    qout.flush();
    QTextStream input(stdin);
    const QString answer = input.readLine().trimmed().toCaseFolded();
    return answer == QStringLiteral("y") || answer == QStringLiteral("yes");
}

QList<Recipe> loadRecipes(const QString& directory, QString* error) {
    QStringList errors;
    const QList<Recipe> recipes = directory.isEmpty()
        ? RecipeStore::loadBuiltIn(&errors)
        : RecipeStore::loadDirectory(directory, &errors);
    if (!errors.isEmpty()) {
        if (error) *error = errors.join(QLatin1Char('\n'));
        return {};
    }
    if (recipes.isEmpty() && error) *error = QStringLiteral("No valid recipes were found.");
    QSet<QString> ids;
    for (const Recipe& recipe : recipes) {
        if (ids.contains(recipe.id)) {
            if (error) *error = QStringLiteral("Duplicate recipe id: %1").arg(recipe.id);
            return {};
        }
        ids.insert(recipe.id);
    }
    return recipes;
}

QByteArray passwordForArchive(const QString& path, QString* error) {
    bool encrypted = false;
    if (!StatePack::isEncrypted(path, &encrypted, error)) return {};
    return encrypted ? readPassword(QStringLiteral("StatePack password: "), false, error) : QByteArray{};
}

void printManifest(const QJsonObject& manifest) {
    const QJsonArray apps = manifest.value(QStringLiteral("apps")).toArray();
    qout << "StatePack created: " << manifest.value(QStringLiteral("createdUtc")).toString() << '\n'
         << "Source: " << manifest.value(QStringLiteral("source")).toObject().value(QStringLiteral("os")).toString() << '\n'
         << "Applications: " << apps.size() << '\n'
         << "Files: " << manifest.value(QStringLiteral("files")).toArray().size() << '\n'
         << "Registry keys: " << manifest.value(QStringLiteral("registry")).toArray().size() << '\n'
         << "Payload: " << humanBytes(manifest.value(QStringLiteral("payloadBytes")).toInteger()) << '\n'
         << "Secrets/exclusions skipped: " << manifest.value(QStringLiteral("excluded")).toArray().size() << "\n\n";
    for (const QJsonValue& value : apps) {
        const QJsonObject app = value.toObject();
        qout << "  " << app.value(QStringLiteral("displayName")).toString()
             << "  [" << app.value(QStringLiteral("id")).toString() << "]\n";
    }
}

} // namespace

int main(int argc, char* argv[]) {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("StateLift"));
    QCoreApplication::setApplicationVersion(QStringLiteral(STATELIFT_VERSION));

    QStringList args = QCoreApplication::arguments();
    args.removeFirst();
    if (args.isEmpty() || takeFlag(&args, QStringLiteral("--help")) || takeFlag(&args, QStringLiteral("-h"))) {
        usage();
        return 0;
    }
    if (takeFlag(&args, QStringLiteral("--version"))) {
        qout << STATELIFT_VERSION << '\n';
        return 0;
    }

    QString error;
    const QString profileRoot = takeValue(&args, QStringLiteral("--profile-root"), &error);
    const QString stateHome = takeValue(&args, QStringLiteral("--state-home"), &error);
    const QString recipesDirectory = takeValue(&args, QStringLiteral("--recipes"), &error);
    if (!error.isEmpty()) {
        qerr << "error: " << error << '\n';
        return 2;
    }
    PathContext context = profileRoot.isEmpty() ? PathContext::system() : PathContext::fixture(profileRoot, stateHome);
    if (!stateHome.isEmpty() && profileRoot.isEmpty()) context.stateHome = QFileInfo(stateHome).absoluteFilePath();
    StateLiftEngine engine(context);

    const QString command = args.takeFirst().toCaseFolded();
    if (command == QStringLiteral("scan")) {
        const bool json = takeFlag(&args, QStringLiteral("--json"));
        const QList<Recipe> recipes = loadRecipes(recipesDirectory, &error);
        if (!error.isEmpty()) { qerr << "error: " << error << '\n'; return 2; }
        const QList<ScanResult> scans = engine.scan(recipes, &error);
        if (!error.isEmpty()) { qerr << "error: " << error << '\n'; return 1; }
        if (json) {
            QJsonArray array;
            for (const ScanResult& result : scans) {
                array.append(QJsonObject{{QStringLiteral("id"), result.recipe.id},
                                         {QStringLiteral("name"), result.recipe.displayName},
                                         {QStringLiteral("detected"), result.installed},
                                         {QStringLiteral("fileRules"), result.existingFileRules},
                                         {QStringLiteral("registryRules"), result.existingRegistryRules}});
            }
            qout << QJsonDocument(array).toJson(QJsonDocument::Indented);
        } else {
            qout << "Supported application settings\n\n";
            for (const ScanResult& result : scans) {
                qout << (result.installed ? "[ready]   " : "[missing] ") << result.recipe.displayName
                     << "  (" << result.recipe.id << ")";
                if (result.installed) qout << "  files:" << result.existingFileRules << " registry:" << result.existingRegistryRules;
                qout << '\n';
            }
        }
        return 0;
    }

    if (command == QStringLiteral("recipes")) {
        const QString action = args.isEmpty() ? QStringLiteral("list") : args.takeFirst().toCaseFolded();
        const QList<Recipe> recipes = loadRecipes(recipesDirectory, &error);
        if (!error.isEmpty()) { qerr << "error: " << error << '\n'; return 2; }
        if (action == QStringLiteral("validate")) {
            qout << "OK: " << recipes.size() << " recipe(s) are valid.\n";
        } else if (action == QStringLiteral("list")) {
            for (const Recipe& recipe : recipes) qout << recipe.id << "\t" << recipe.displayName << "\t" << recipe.version << '\n';
        } else {
            qerr << "error: recipes expects list or validate.\n";
            return 2;
        }
        return 0;
    }

    if (command == QStringLiteral("pack")) {
        if (args.isEmpty()) { qerr << "error: pack requires an output path.\n"; return 2; }
        const QString output = QFileInfo(args.takeFirst()).absoluteFilePath();
        const bool encrypt = takeFlag(&args, QStringLiteral("--encrypt"));
        const bool force = takeFlag(&args, QStringLiteral("--force"));
        const QString appList = takeValue(&args, QStringLiteral("--apps"), &error);
        if (!error.isEmpty() || !args.isEmpty()) { qerr << "error: invalid pack options. " << error << '\n'; return 2; }
        if (QFileInfo::exists(output) && !force) {
            qerr << "error: output already exists; use --force to replace it.\n";
            return 2;
        }
        const QList<Recipe> recipes = loadRecipes(recipesDirectory, &error);
        if (!error.isEmpty()) { qerr << "error: " << error << '\n'; return 2; }
        QByteArray password;
        if (encrypt) {
            password = readPassword(QStringLiteral("New StatePack password: "), true, &error);
            if (password.isEmpty()) { qerr << "error: " << error << '\n'; return 2; }
        }
        const QStringList selected = appList.isEmpty() ? QStringList{} : appList.split(QLatin1Char(','), Qt::SkipEmptyParts);
        QJsonObject summary;
        const bool ok = engine.pack(output, recipes, selected, password, &summary, &error);
        Crypto::wipe(password);
        if (!ok) { qerr << "error: " << error << '\n'; return 1; }
        qout << "Created " << QDir::toNativeSeparators(output) << '\n';
        printManifest(summary);
        return 0;
    }

    if (command == QStringLiteral("inspect")) {
        if (args.isEmpty()) { qerr << "error: inspect requires an archive.\n"; return 2; }
        const QString archive = QFileInfo(args.takeFirst()).absoluteFilePath();
        const bool json = takeFlag(&args, QStringLiteral("--json"));
        QByteArray password = passwordForArchive(archive, &error);
        if (!error.isEmpty()) { qerr << "error: " << error << '\n'; return 1; }
        QJsonObject manifest;
        const bool ok = engine.inspect(archive, password, &manifest, &error);
        Crypto::wipe(password);
        if (!ok) { qerr << "error: " << error << '\n'; return 1; }
        if (json) qout << QJsonDocument(manifest).toJson(QJsonDocument::Indented);
        else printManifest(manifest);
        return 0;
    }

    if (command == QStringLiteral("restore")) {
        if (args.isEmpty()) { qerr << "error: restore requires an archive.\n"; return 2; }
        const QString archive = QFileInfo(args.takeFirst()).absoluteFilePath();
        const bool preview = takeFlag(&args, QStringLiteral("--preview"));
        const bool install = takeFlag(&args, QStringLiteral("--install"));
        const bool yes = takeFlag(&args, QStringLiteral("--yes"));
        if (!args.isEmpty()) { qerr << "error: invalid restore options.\n"; return 2; }
        QByteArray password = passwordForArchive(archive, &error);
        if (!error.isEmpty()) { qerr << "error: " << error << '\n'; return 1; }
        QJsonArray changes;
        if (!engine.previewRestore(archive, password, &changes, &error)) {
            Crypto::wipe(password); qerr << "error: " << error << '\n'; return 1;
        }
        qout << "Restore plan (no changes made yet)\n\n";
        for (const QJsonValue& value : changes) {
            const QJsonObject change = value.toObject();
            qout << '[' << change.value(QStringLiteral("action")).toString() << "] "
                 << change.value(QStringLiteral("target")).toString() << '\n';
        }
        if (install) {
            QJsonObject restoreManifest;
            if (!engine.inspect(archive, password, &restoreManifest, &error)) {
                Crypto::wipe(password); qerr << "error: " << error << '\n'; return 1;
            }
            qout << "\nWinGet packages (installed versions are not upgraded):\n";
            for (const QJsonValue& value : restoreManifest.value(QStringLiteral("apps")).toArray()) {
                qout << "  " << value.toObject().value(QStringLiteral("wingetId")).toString() << '\n';
            }
        }
        if (preview) { Crypto::wipe(password); return 0; }
        if (!yes && !confirm(QStringLiteral("Apply this plan and create a rollback session?"))) {
            Crypto::wipe(password); qout << "Cancelled.\n"; return 0;
        }
        QString session;
        const bool ok = engine.restore(archive, password, install, &session, &error);
        Crypto::wipe(password);
        if (!ok) { qerr << "error: " << error << '\n'; return 1; }
        qout << "Restore completed. Rollback session: " << session << '\n';
        return 0;
    }

    if (command == QStringLiteral("rollback")) {
        if (args.isEmpty() || args.first().compare(QStringLiteral("list"), Qt::CaseInsensitive) == 0) {
            for (const QString& session : engine.rollbackSessions()) qout << session << '\n';
            return 0;
        }
        const QString session = args.takeFirst();
        const bool yes = takeFlag(&args, QStringLiteral("--yes"));
        if (!args.isEmpty()) { qerr << "error: invalid rollback options.\n"; return 2; }
        if (!yes && !confirm(QStringLiteral("Restore files and registry from session %1?").arg(session))) {
            qout << "Cancelled.\n"; return 0;
        }
        if (!engine.rollback(session, &error)) { qerr << "error: " << error << '\n'; return 1; }
        qout << "Rollback completed.\n";
        return 0;
    }

    qerr << "error: unknown command '" << command << "'.\n\n";
    usage();
    return 2;
}
