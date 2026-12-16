import * as vscode from 'vscode';
import {
  DidChangeConfigurationNotification,
  LanguageClient,
  LanguageClientOptions,
  ServerOptions,
  TransportKind,
} from 'vscode-languageclient/node';

let client: LanguageClient | undefined;
let watchers: vscode.FileSystemWatcher[] = [];

function getSweatSettings() {
  const config = vscode.workspace.getConfiguration('sweat');
  return {
    serverPath: config.get<string>('serverPath', 'sweat'),
    serverArgs: config.get<string[]>('serverArgs', ['lsp']),
    inlayHintsEnabled: config.get<boolean>('inlayHints.enable', true),
    semanticTokensEnabled: config.get<boolean>('semanticTokens.enable', true),
  };
}

function disposeWatchers(): void {
  for (const watcher of watchers) {
    watcher.dispose();
  }
  watchers = [];
}

function createClient(): LanguageClient {
  disposeWatchers();
  const settings = getSweatSettings();

  const serverOptions: ServerOptions = {
    run: {
      command: settings.serverPath,
      args: settings.serverArgs,
      transport: TransportKind.stdio,
    },
    debug: {
      command: settings.serverPath,
      args: settings.serverArgs,
      transport: TransportKind.stdio,
    },
  };

  watchers = [
    vscode.workspace.createFileSystemWatcher('**/*.swt'),
    vscode.workspace.createFileSystemWatcher('**/sweat.json'),
    vscode.workspace.createFileSystemWatcher('**/sweat.lock'),
    vscode.workspace.createFileSystemWatcher('**/sweat.sig'),
  ];

  const clientOptions: LanguageClientOptions = {
    documentSelector: [
      { scheme: 'file', language: 'sweat' },
      { scheme: 'untitled', language: 'sweat' },
    ],
    initializationOptions: {
      inlayHints: { enable: settings.inlayHintsEnabled },
      semanticTokens: { enable: settings.semanticTokensEnabled },
    },
    synchronize: {
      configurationSection: 'sweat',
      fileEvents: watchers,
    },
  };

  // Client ID 'sweat' binds VS Code's `sweat.trace.server` setting automatically.
  return new LanguageClient(
    'sweat',
    'Sweat Language Server',
    serverOptions,
    clientOptions
  );
}

async function restartClient(): Promise<void> {
  if (client) {
    await client.stop();
    client = undefined;
  }
  disposeWatchers();
  client = createClient();
  await client.start();
}

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  client = createClient();
  await client.start();

  const restartCmd = vscode.commands.registerCommand('sweat.restartServer', async () => {
    await restartClient();
    vscode.window.showInformationMessage('Sweat Language Server restarted.');
  });

  const configSub = vscode.workspace.onDidChangeConfiguration(async (event) => {
    if (event.affectsConfiguration('sweat.serverPath') || event.affectsConfiguration('sweat.serverArgs')) {
      await restartClient();
      return;
    }
    if (
      client &&
      (event.affectsConfiguration('sweat.inlayHints.enable') ||
        event.affectsConfiguration('sweat.semanticTokens.enable'))
    ) {
      const settings = getSweatSettings();
      await client.sendNotification(DidChangeConfigurationNotification.type, {
        settings: {
          sweat: {
            inlayHints: { enable: settings.inlayHintsEnabled },
            semanticTokens: { enable: settings.semanticTokensEnabled },
          },
        },
      });
    }
  });

  context.subscriptions.push(
    restartCmd,
    configSub,
    {
      dispose: () => {
        disposeWatchers();
        if (client) {
          void client.stop();
          client = undefined;
        }
      },
    }
  );
}

export async function deactivate(): Promise<void> {
  disposeWatchers();
  if (client) {
    await client.stop();
    client = undefined;
  }
}
