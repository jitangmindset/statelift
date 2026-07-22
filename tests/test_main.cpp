#include "Crypto.h"
#include "Registry.h"
#include "StateLift.h"
#include "StatePack.h"

#include <windows.h>

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QTemporaryDir>
#include <QUuid>

using namespace statelift;

namespace {

int failures = 0;

void check(bool condition, const char* message) {
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", message);
        ++failures;
    }
}

bool put(const QString& path, const QByteArray& data) {
    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile file(path);
    return file.open(QIODevice::WriteOnly | QIODevice::Truncate) && file.write(data) == data.size();
}

QByteArray get(const QString& path) {
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) return {};
    return file.readAll();
}

QJsonObject registryValue(const QString& name, DWORD type, const QByteArray& data) {
    return QJsonObject{{QStringLiteral("exists"), true},
                       {QStringLiteral("values"), QJsonArray{QJsonObject{
                           {QStringLiteral("name"), name},
                           {QStringLiteral("type"), static_cast<qint64>(type)},
                           {QStringLiteral("data"), QString::fromLatin1(data.toBase64())}}}},
                       {QStringLiteral("children"), QJsonObject{}}};
}

} // namespace

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);
    QTemporaryDir temporary;
    check(temporary.isValid(), "temporary directory should be available");
    if (!temporary.isValid()) return 1;

    QString error;
    const QList<PackEntry> entries = {
        {QStringLiteral("_manifest.json"), QByteArrayLiteral("{\"schemaVersion\":1}")},
        {QStringLiteral("files/Demo.App/0"), QByteArrayLiteral("hello state")}
    };
    const QString plainPack = QDir(temporary.path()).filePath(QStringLiteral("plain.state"));
    check(StatePack::write(plainPack, entries, {}, &error), qPrintable(error));
    PackContents plainContents;
    check(StatePack::read(plainPack, {}, &plainContents, &error), qPrintable(error));
    check(plainContents.entries.value(QStringLiteral("files/Demo.App/0")) == QByteArrayLiteral("hello state"),
          "plain StatePack should round-trip");
    QByteArray damagedBytes = get(plainPack);
    damagedBytes[damagedBytes.size() - 1] = static_cast<char>(damagedBytes.at(damagedBytes.size() - 1) ^ 0x5a);
    const QString damagedPack = QDir(temporary.path()).filePath(QStringLiteral("damaged.state"));
    check(put(damagedPack, damagedBytes), "damaged fixture should be written");
    check(!StatePack::read(damagedPack, {}, &plainContents, &error),
          "damaged plaintext StatePack must fail integrity validation");

    const QByteArray password = QByteArrayLiteral("correct horse battery staple");
    const QString encryptedPack = QDir(temporary.path()).filePath(QStringLiteral("encrypted.state"));
    check(StatePack::write(encryptedPack, entries, password, &error), qPrintable(error));
    bool encrypted = false;
    check(StatePack::isEncrypted(encryptedPack, &encrypted, &error) && encrypted,
          "encrypted header should be detected");
    PackContents encryptedContents;
    check(StatePack::read(encryptedPack, password, &encryptedContents, &error), qPrintable(error));
    check(!StatePack::read(encryptedPack, QByteArrayLiteral("wrong password"), &encryptedContents, &error),
          "wrong password must fail authentication");

    const QString sourceRoot = QDir(temporary.path()).filePath(QStringLiteral("source"));
    const QString destinationRoot = QDir(temporary.path()).filePath(QStringLiteral("destination"));
    const PathContext sourceContext = PathContext::fixture(sourceRoot);
    const PathContext destinationContext = PathContext::fixture(destinationRoot);
    const QString sourceSettings = QDir(sourceContext.appData).filePath(QStringLiteral("Demo/settings.ini"));
    const QString destinationSettings = QDir(destinationContext.appData).filePath(QStringLiteral("Demo/settings.ini"));
    check(put(sourceSettings, QByteArrayLiteral("theme=dark\n")), "source fixture should be written");
    check(put(QDir(sourceContext.appData).filePath(QStringLiteral("Demo/secrets.json")),
              QByteArrayLiteral("{\"api_token\":\"do-not-migrate-this\"}")),
          "secret fixture should be written");
    check(put(destinationSettings, QByteArrayLiteral("theme=light\n")), "destination fixture should be written");

    Recipe demo;
    demo.id = QStringLiteral("Demo.App");
    demo.displayName = QStringLiteral("Demo App");
    demo.version = QStringLiteral("1.0.0");
    demo.wingetId = QStringLiteral("Demo.App");
    demo.displayNamePatterns = {QStringLiteral("Demo App*")};
    demo.files = {FileRule{QStringLiteral("%APPDATA%/Demo"), true, {}}};
    const QString migrationPack = QDir(temporary.path()).filePath(QStringLiteral("migration.state"));
    StateLiftEngine sourceEngine(sourceContext);
    QJsonObject summary;
    error.clear();
    check(sourceEngine.pack(migrationPack, {demo}, {demo.id}, {}, &summary, &error), qPrintable(error));
    check(summary.value(QStringLiteral("files")).toArray().size() == 1, "one settings file should be packed");
    check(summary.value(QStringLiteral("excluded")).toArray().size() == 1, "secret-like settings should be excluded");

    StateLiftEngine destinationEngine(destinationContext);
    QJsonArray changes;
    check(destinationEngine.previewRestore(migrationPack, {}, &changes, &error), qPrintable(error));
    check(changes.size() == 1 && changes.first().toObject().value(QStringLiteral("action")) == QStringLiteral("replace"),
          "preview should report replacement");
    QString session;
    check(destinationEngine.restore(migrationPack, {}, false, &session, &error), qPrintable(error));
    check(get(destinationSettings) == QByteArrayLiteral("theme=dark\n"), "restore should move real settings bytes");
    check(!session.isEmpty(), "restore should create a rollback session");
    check(destinationEngine.rollback(session, &error), qPrintable(error));
    check(get(destinationSettings) == QByteArrayLiteral("theme=light\n"), "rollback should restore previous bytes");

    check(!destinationContext.isAllowedTarget(QDir(destinationContext.appData).filePath(QStringLiteral("Demo/evil.exe"))),
          "executable restore targets must be rejected");
    check(destinationContext.expand(QStringLiteral("%APPDATA%/../escape"), &error).isEmpty(),
          "path traversal must be rejected");
    check(destinationContext.expand(QStringLiteral("%APPDATA%/Demo/file.txt:stream"), &error).isEmpty(),
          "NTFS alternate stream paths must be rejected");
    check(destinationContext.expand(QStringLiteral("%APPDATA%/Demo/NUL.txt"), &error).isEmpty(),
          "reserved Windows device names must be rejected");

    const QString registryKey = QStringLiteral("HKCU\\Software\\StateLiftTests\\") +
                                QUuid::createUuid().toString(QUuid::Id128);
    const QByteArray one = QByteArray::fromRawData("\x01\x00\x00\x00", 4);
    const QByteArray two = QByteArray::fromRawData("\x02\x00\x00\x00", 4);
    check(Registry::apply(registryKey, registryValue(QStringLiteral("Mode"), REG_DWORD, one), &error), qPrintable(error));
    const QJsonObject snapshot = Registry::snapshot(registryKey, &error);
    check(snapshot.value(QStringLiteral("exists")).toBool(), "registry snapshot should exist");
    check(Registry::apply(registryKey, registryValue(QStringLiteral("Mode"), REG_DWORD, two), &error), qPrintable(error));
    check(Registry::removeTree(registryKey, &error), qPrintable(error));
    check(Registry::apply(registryKey, snapshot, &error), qPrintable(error));
    const QJsonObject restoredRegistry = Registry::snapshot(registryKey, &error);
    check(restoredRegistry.value(QStringLiteral("values")).toArray().first().toObject().value(QStringLiteral("data")) ==
              QString::fromLatin1(one.toBase64()), "registry snapshot should round-trip");
    check(Registry::removeTree(registryKey, &error), qPrintable(error));

    if (failures == 0) fprintf(stdout, "All StateLift tests passed.\n");
    return failures == 0 ? 0 : 1;
}
