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
import org.apache.fluss.lake.iceberg.utils.FlussToIcebergPredicateConverter;
import org.apache.fluss.lake.iceberg.utils.IcebergCatalogUtils;
import org.apache.fluss.lake.serializer.SimpleVersionedSerializer;
import org.apache.fluss.lake.source.LakeSource;
import org.apache.fluss.lake.source.Planner;
import org.apache.fluss.lake.source.RecordReader;
import org.apache.fluss.metadata.TablePath;
import org.apache.fluss.predicate.Predicate;
import org.apache.fluss.utils.ArrayUtils;

import org.apache.iceberg.Schema;
import org.apache.iceberg.Table;
import org.apache.iceberg.catalog.Catalog;
import org.apache.iceberg.expressions.Expression;
import org.apache.iceberg.expressions.Expressions;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.annotation.Nullable;

import java.io.Closeable;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import static org.apache.fluss.lake.iceberg.utils.IcebergConversions.toIceberg;

/** Iceberg lake source. */
public class IcebergLakeSource implements LakeSource<IcebergSplit> {
    private static final long serialVersionUID = 1L;
    private static final Logger LOG = LoggerFactory.getLogger(IcebergLakeSource.class);
    private final Configuration icebergConfig;
    private final TablePath tablePath;
    private @Nullable int[][] project;
    private @Nullable Expression filter;

    /**
     * The catalog that the record readers of this source share. Each catalog owns a REST client, a
     * FileIO and their thread pools, so one per split (one per data file) piles up on the heap of a
     * long-running reader. It is counted: the source holds one reference until {@link #close()},
     * and each record reader holds one until its iterator is closed; the catalog is closed when the
     * last reference goes. Guarded by {@code this}: the fetcher threads of one source may create
     * and close readers at the same time, e.g. while a new fetcher starts and an idle one shuts
     * down. Transient: a copy or a deserialized source starts without one.
     */
    private transient @Nullable CountedCatalog readerCatalog;

    public IcebergLakeSource(Configuration icebergConfig, TablePath tablePath) {
        this.icebergConfig = icebergConfig;
        this.tablePath = tablePath;
    }

    private IcebergLakeSource(IcebergLakeSource source) {
        this.icebergConfig = new Configuration(source.icebergConfig);
        this.tablePath = source.tablePath;
        this.project = ArrayUtils.deepCopy(source.project);
        this.filter = source.filter;
    }

    @Override
    public IcebergLakeSource copy() {
        return new IcebergLakeSource(this);
    }

    @Override
    public void withProject(int[][] project) {
        this.project = ArrayUtils.deepCopy(project);
    }

    @Override
    public void withLimit(int limit) {
        throw new UnsupportedOperationException("Not impl.");
    }

    @Override
    public FilterPushDownResult withFilters(List<Predicate> predicates) {
        if (predicates.isEmpty()) {
            filter = null;
            return FilterPushDownResult.of(Collections.emptyList(), Collections.emptyList());
        }

        List<Predicate> unConsumedPredicates = new ArrayList<>();
        List<Predicate> consumedPredicates = new ArrayList<>();
        List<Expression> converted = new ArrayList<>();
        Schema schema = getSchema(tablePath);
        for (Predicate predicate : predicates) {
            Optional<Expression> optPredicate =
                    FlussToIcebergPredicateConverter.convert(schema, predicate);
            if (optPredicate.isPresent()) {
                consumedPredicates.add(predicate);
                converted.add(optPredicate.get());
            } else {
                unConsumedPredicates.add(predicate);
            }
        }
        filter = converted.stream().reduce(Expressions::and).orElse(null);
        return FilterPushDownResult.of(consumedPredicates, unConsumedPredicates);
    }

    @Override
    public Planner<IcebergSplit> createPlanner(PlannerContext context) throws IOException {
        return new IcebergSplitPlanner(icebergConfig, tablePath, context.snapshotId(), filter);
    }

    @Override
    public RecordReader createRecordReader(ReaderContext<IcebergSplit> context) throws IOException {
        CountedCatalog catalog = acquireReaderCatalog();
        try {
            Table table = catalog.catalog.loadTable(toIceberg(tablePath));
            return new IcebergRecordReader(
                    context.lakeSplit().fileScanTask(),
                    table,
                    project,
                    () -> releaseReaderCatalog(catalog));
        } catch (RuntimeException | Error e) {
            releaseReaderCatalog(catalog);
            throw e;
        }
    }

    /** Releases the source's reference to the shared catalog; open readers keep it until closed. */
    @Override
    public void close() {
        CountedCatalog catalog;
        synchronized (this) {
            catalog = readerCatalog;
            readerCatalog = null;
        }
        if (catalog != null) {
            releaseReaderCatalog(catalog);
        }
    }

    private synchronized CountedCatalog acquireReaderCatalog() {
        if (readerCatalog == null) {
            // the first reference is the source's own, released by close()
            readerCatalog =
                    new CountedCatalog(IcebergCatalogUtils.createIcebergCatalog(icebergConfig));
            readerCatalog.references = 1;
        }
        readerCatalog.references++;
        return readerCatalog;
    }

    private void releaseReaderCatalog(CountedCatalog catalog) {
        boolean last;
        synchronized (this) {
            last = --catalog.references == 0;
        }
        if (last) {
            closeCatalog(catalog.catalog);
        }
    }

    private static void closeCatalog(Catalog catalog) {
        if (catalog instanceof Closeable) {
            try {
                ((Closeable) catalog).close();
            } catch (IOException | RuntimeException e) {
                LOG.warn("Failed to close the Iceberg catalog of a lake source.", e);
            }
        }
    }

    private static final class CountedCatalog {
        private final Catalog catalog;
        private int references;

        private CountedCatalog(Catalog catalog) {
            this.catalog = catalog;
        }
    }

    @Override
    public SimpleVersionedSerializer<IcebergSplit> getSplitSerializer() {
        return new IcebergSplitSerializer();
    }

    private Schema getSchema(TablePath tablePath) {
        Catalog catalog = IcebergCatalogUtils.createIcebergCatalog(icebergConfig);
        try {
            return catalog.loadTable(toIceberg(tablePath)).schema();
        } finally {
            closeCatalog(catalog);
        }
    }
}
