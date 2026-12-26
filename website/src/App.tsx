import { useState } from 'react';
import Header from './components/Header';
import ProjectDescription from './components/ProjectDescription';
import SchemaBuilder from './components/SchemaBuilder';
import EncoderDecoder from './components/EncoderDecoder';
import AsnSchemaParser from './components/AsnSchemaParser';
import SchemaExplorer from './components/SchemaExplorer';
import Footer from './components/Footer';
import type { SchemaNode } from 'asn1-per-ts';

const DEFAULT_SCHEMA: SchemaNode = {
  type: 'SEQUENCE',
  fields: [
    { name: 'id', schema: { type: 'INTEGER', min: 0, max: 255 } },
    { name: 'active', schema: { type: 'BOOLEAN' } },
    {
      name: 'status',
      schema: { type: 'ENUMERATED', values: ['pending', 'approved', 'rejected'] },
    },
  ],
};

export default function App() {
  const [activeTab, setActiveTab] = useState<'codec' | 'explorer'>('codec');
  const [schema, setSchema] = useState<SchemaNode>(DEFAULT_SCHEMA);
  const [schemaText, setSchemaText] = useState(JSON.stringify(DEFAULT_SCHEMA, null, 2));
  const [schemaError, setSchemaError] = useState<string | null>(null);

  const handleSchemaChange = (text: string) => {
    setSchemaText(text);
    try {
      const parsed = JSON.parse(text) as SchemaNode;
      setSchema(parsed);
      setSchemaError(null);
    } catch (e: unknown) {
      setSchemaError(e instanceof Error ? e.message : 'Invalid JSON');
    }
  };

  return (
    <div className="min-h-screen flex flex-col">
      <Header />
      <main className="flex-1 max-w-6xl mx-auto w-full px-4 py-8 space-y-8">
        <ProjectDescription />

        <div className="flex gap-2">
          <button
            onClick={() => setActiveTab('codec')}
            className={`px-4 py-2 text-sm rounded-lg transition-colors ${
              activeTab === 'codec'
                ? 'bg-indigo-600 text-white'
                : 'bg-gray-100 text-gray-700 hover:bg-gray-200'
            }`}
          >
            Encode / Decode
          </button>
          <button
            onClick={() => setActiveTab('explorer')}
            className={`px-4 py-2 text-sm rounded-lg transition-colors ${
              activeTab === 'explorer'
                ? 'bg-indigo-600 text-white'
                : 'bg-gray-100 text-gray-700 hover:bg-gray-200'
            }`}
          >
            Schema Explorer
          </button>
        </div>

        {activeTab === 'codec' ? (
          <>
            <section>
              <h2 className="text-xl font-semibold mb-4">ASN.1 Schema Parser</h2>
              <div className="bg-white rounded-lg border border-gray-200 p-6">
                <AsnSchemaParser onSchemaSelect={handleSchemaChange} />
              </div>
            </section>

            <SchemaBuilder
              schemaText={schemaText}
              schemaError={schemaError}
              onChange={handleSchemaChange}
            />

            <EncoderDecoder schema={schema} schemaError={schemaError} />
          </>
        ) : (
          <section>
            <h2 className="text-xl font-semibold mb-4">Schema Explorer</h2>
            <p className="text-sm text-gray-600 mb-4">
              Parse an ASN.1 module, then fill in values with constraint validation and encode them
              to PER hex, or generate TypeScript types and codecs from it.
            </p>
            <div className="bg-white rounded-lg border border-gray-200 p-6">
              <SchemaExplorer />
            </div>
          </section>
        )}
      </main>
      <Footer />
    </div>
  );
}
