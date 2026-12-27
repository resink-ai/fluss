/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.fluss.lake.iceberg.source;

import org.apache.fluss.config.Configuration;
import org.apache.fluss.lake.source.LakeSource;
import org.apache.fluss.lake.source.RecordReader;
import org.apache.fluss.metadata.TablePath;
import org.apache.fluss.record.LogRecord;
import org.apache.fluss.utils.CloseableIterator;

import org.apache.iceberg.PartitionSpec;
import org.apache.iceberg.Schema;
import org.apache.iceberg.Table;
import org.apache.iceberg.data.Record;
import org.apache.iceberg.hadoop.HadoopCatalog;
import org.apache.iceberg.types.Types;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.apache.iceberg.types.Types.NestedField.optional;
import static org.apache.iceberg.types.Types.NestedField.required;
import static org.assertj.core.api.Assertions.assertThat;

/** The catalog that the record readers of an {@link IcebergLakeSource} share. */
class IcebergLakeSourceCatalogTest extends IcebergSourceTestBase {

    private static final Schema SCHEMA =
            new Schema(
                    required(1, "id", Types.IntegerType.get()),
                    optional(2, "name", Types.StringType.get()),
                    required(3, "__bucket", Types.IntegerType.get()),
                    required(4, "__offset", Types.LongType.get()),
                    required(5, "__timestamp", Types.TimestampType.withZone()));

    private static final int FILES = 5;
    private static final TablePath TABLE = TablePath.of("fluss", "test_shared_catalog");
    private static List<IcebergSplit> splits;

    /** A Hadoop catalog that counts how many were created and closed. */
    public static class CountingCatalog extends HadoopCatalog {
        static final AtomicInteger CREATED = new AtomicInteger();
        static final AtomicInteger CLOSED = new AtomicInteger();

        public CountingCatalog() {
            CREATED.incrementAndGet();
        }

        @Override
        public void close() throws IOException {
            CLOSED.incrementAndGet();
            super.close();
        }
    }

    @BeforeAll
    protected static void beforeAll() {
        IcebergSourceTestBase.beforeAll();
    }

    @BeforeEach
    void prepare() throws Exception {
        if (splits == null) {
            createTable(
                    TABLE,
                    SCHEMA,
                    PartitionSpec.builderFor(SCHEMA).bucket("id", DEFAULT_BUCKET_NUM).build());
            Table table = getTable(TABLE);
            for (int i = 0; i < FILES; i++) { // one data file per write: one split each
                table.refresh();
                List<Record> rows = new ArrayList<>();
                rows.add(
                        createIcebergRecord(
                                SCHEMA,
                                i,
                                "name" + i,
                                0,
                                (long) i,
                                OffsetDateTime.now(ZoneOffset.UTC)));
                writeRecord(table, rows, null, 0);
            }
            table.refresh();
            splits =
                    lakeStorage
                            .createLakeSource(TABLE)
                            .createPlanner(() -> table.currentSnapshot().snapshotId())
                            .plan();
            assertThat(splits).hasSize(FILES);
        }
        CountingCatalog.CREATED.set(0);
        CountingCatalog.CLOSED.set(0);
    }

    private static IcebergLakeSource countingSource() {
        Configuration conf = new Configuration();
        conf.setString("warehouse", "file://" + tempWarehouseDir);
        conf.setString("catalog-impl", CountingCatalog.class.getName());
        conf.setString("name", "fluss_test_catalog");
        return new IcebergLakeSource(conf, TABLE);
    }

    private static int readAll(LakeSource<IcebergSplit> source, IcebergSplit split)
            throws Exception {
        RecordReader reader = source.createRecordReader(() -> split);
        int n = 0;
        try (CloseableIterator<LogRecord> it = reader.read()) {
            while (it.hasNext()) {
                it.next();
                n++;
            }
        }
        return n;
    }

    @Test
    void testManySplitsCreateOneCatalog() throws Exception {
        IcebergLakeSource source = countingSource();
        int rows = 0;
        for (IcebergSplit split : splits) {
            rows += readAll(source, split);
        }
        assertThat(rows).isEqualTo(FILES);
        assertThat(CountingCatalog.CREATED).hasValue(1);
        assertThat(CountingCatalog.CLOSED).hasValue(0);

        source.close();
        assertThat(CountingCatalog.CLOSED).hasValue(1);
    }

    @Test
    void testOpenReaderOutlivesClose() throws Exception {
        IcebergLakeSource source = countingSource();
        RecordReader reader = source.createRecordReader(() -> splits.get(0));
        source.close(); // the reader still holds the catalog
        assertThat(CountingCatalog.CLOSED).hasValue(0);
        int n = 0;
        try (CloseableIterator<LogRecord> it = reader.read()) {
            while (it.hasNext()) {
                it.next();
                n++;
            }
        }
        assertThat(n).isEqualTo(1);
        assertThat(CountingCatalog.CLOSED).hasValue(1);

        // a source used again after close gets a new catalog, closed again by close
        readAll(source, splits.get(1));
        source.close();
        assertThat(CountingCatalog.CREATED).hasValue(2);
        assertThat(CountingCatalog.CLOSED).hasValue(2);
    }

    @Test
    void testReadersFromManyThreads() throws Exception {
        IcebergLakeSource source = countingSource();
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            List<Future<Integer>> reads = new ArrayList<>();
            for (int round = 0; round < 20; round++) {
                for (IcebergSplit split : splits) {
                    reads.add(pool.submit(() -> readAll(source, split)));
                }
            }
            int rows = 0;
            for (Future<Integer> f : reads) {
                rows += f.get(60, TimeUnit.SECONDS);
            }
            assertThat(rows).isEqualTo(20 * FILES);
        } finally {
            pool.shutdown();
        }
        source.close();
        // every catalog that was created is closed, and with the source's own reference held
        // throughout there was only one
        assertThat(CountingCatalog.CREATED).hasValue(1);
        assertThat(CountingCatalog.CLOSED).hasValue(1);
    }
}
