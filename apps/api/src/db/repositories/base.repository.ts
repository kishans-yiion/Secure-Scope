import type { DatabaseSync } from 'node:sqlite';
import { db } from '../database.js';

export abstract class BaseRepository {
  protected readonly db: DatabaseSync = db;

  protected param(val: string | string[] | undefined): string {
    return Array.isArray(val) ? (val[0] ?? '') : (val ?? '');
  }
}
