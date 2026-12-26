import { useMemo, useState } from 'react';
import { generateTypeScript } from 'asn1-per-ts';
import type { SchemaRegistry } from 'asn1-per-ts';

interface GeneratedTypesProps {
  schemas: SchemaRegistry;
  moduleName: string;
}

export default function GeneratedTypes({ schemas, moduleName }: GeneratedTypesProps) {
  const [emitRuntime, setEmitRuntime] = useState(true);
  const code = useMemo(
    () => generateTypeScript(schemas, { moduleName, emitRuntime }),
    [schemas, moduleName, emitRuntime]
  );

  const command = `npx asn1-per-ts types ${moduleName}.asn ${moduleName}.ts${
    emitRuntime ? '' : ' --no-runtime'
  }`;

  const handleDownload = () => {
    const url = URL.createObjectURL(new Blob([code], { type: 'text/plain' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = `${moduleName}.ts`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-3">
      <div className="flex items-center gap-2 flex-wrap">
        <label className="flex items-center gap-2 cursor-pointer mr-auto">
          <input
            type="checkbox"
            checked={emitRuntime}
            onChange={(e) => setEmitRuntime(e.target.checked)}
            className="w-4 h-4 rounded border-gray-300 text-indigo-600 focus:ring-indigo-300"
          />
          <span className="text-sm text-gray-600">Include schemas and codecs</span>
        </label>
        <button
          onClick={() => navigator.clipboard.writeText(code)}
          className="text-xs px-3 py-1.5 bg-gray-100 text-gray-700 rounded hover:bg-gray-200 transition-colors"
        >
          Copy
        </button>
        <button
          onClick={handleDownload}
          className="text-xs px-3 py-1.5 bg-gray-100 text-gray-700 rounded hover:bg-gray-200 transition-colors"
        >
          Download .ts
        </button>
      </div>

      <pre className="text-xs font-mono bg-gray-50 border border-gray-200 rounded p-3 overflow-auto max-h-96 text-gray-700">
        {code}
      </pre>

      <p className="text-xs text-gray-500">
        Same output from the command line:{' '}
        <code className="font-mono text-gray-700 break-all">{command}</code>
      </p>
    </div>
  );
}
